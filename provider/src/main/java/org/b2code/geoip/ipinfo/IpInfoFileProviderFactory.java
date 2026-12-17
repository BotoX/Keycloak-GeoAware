package org.b2code.geoip.ipinfo;

import com.google.auto.service.AutoService;
import com.maxmind.db.Metadata;
import com.maxmind.db.Reader;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.geoip.GeoIpProviderFactory;
import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.timer.TimerProvider;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

@JBossLog
@AutoService(GeoIpProviderFactory.class)
public class IpInfoFileProviderFactory extends ServerInfoAwareFactory implements GeoIpProviderFactory {

    public static final String PROVIDER_ID = "ipinfo-file";
    public static final String MMDB_FILE_EXTENSION = ".mmdb";
    static final String DEFAULT_ASN_OVERRIDES_FILE = "asn-overrides.csv";
    static final long MAX_OVERRIDES_FILE_BYTES = 4L * 1024 * 1024; // 4 MiB safety cap
    static final int MAX_OVERRIDES_ENTRIES = 50_000;

    private static final String DB_PATH_CONFIG_PARAM = "dbPath";
    private static final String DB_NAME_CONFIG_PARAM = "dbName";
    private static final String ASN_OVERRIDES_FILE_CONFIG_PARAM = "asnOverridesFile";
    private static final String RELOAD_CHECK_INTERVAL_PARAM = "reloadCheckIntervalSeconds";
    private static final long RELOAD_CHECK_INTERVAL_DEFAULT_SECONDS = 300L;

    private record FileSignature(long mtimeMillis, long size) {
        static final FileSignature MISSING = new FileSignature(-1L, -1L);
    }

    private Config.Scope config;
    private final AtomicReference<Reader> readerRef = new AtomicReference<>();
    private final AtomicReference<Map<Long, IpInfoFileProvider.AsnOverride>> asnOverridesRef = new AtomicReference<>(Map.of());
    private final AtomicLong lastCheckMillis = new AtomicLong(0L);
    private volatile Path loadedFile;
    private volatile long loadedModifiedMillis = -1L;
    private volatile long loadedSize = -1L;
    private volatile Path loadedOverridesFile;
    private volatile FileSignature loadedOverridesSig = FileSignature.MISSING;

    @Override
    public GeoIpProvider create(KeycloakSession session) {
        return new IpInfoFileProvider(session, this::getReader, this::getAsnOverrides);
    }

    @Override
    public void init(Config.Scope config) {
        this.config = config;
    }

    private static final String RELOAD_TASK_NAME = PluginConstants.PLUGIN_NAME + "_IpInfoReloadTask";
    private volatile boolean timerScheduled = false;

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        reloadIfNeeded(true);
        scheduleBackgroundReload(factory);
    }

    private void scheduleBackgroundReload(KeycloakSessionFactory factory) {
        long intervalSeconds = getReloadCheckIntervalSeconds();
        if (factory == null || intervalSeconds <= 0) {
            return;
        }
        try (KeycloakSession session = factory.create()) {
            TimerProvider timer = session.getProvider(TimerProvider.class);
            if (timer != null) {
                timer.scheduleTask(s -> reloadIfNeeded(false), intervalSeconds * 1000L, RELOAD_TASK_NAME);
                timerScheduled = true;
            }
        } catch (Exception e) {
            log.debug("Could not schedule background MMDB reload timer; falling back to lazy reload checks", e);
        }
    }

    Reader getReader() {
        if (!timerScheduled) {
            reloadIfNeeded(false);
        }
        return readerRef.get();
    }

    Map<Long, IpInfoFileProvider.AsnOverride> getAsnOverrides() {
        if (!timerScheduled) {
            reloadIfNeeded(false);
        }
        return asnOverridesRef.get();
    }

    void reloadIfNeeded(boolean force) {
        long intervalMillis = getReloadCheckIntervalSeconds() * 1000L;
        long now = System.currentTimeMillis();
        if (!force) {
            if (intervalMillis <= 0) {
                return;
            }
            long prev = lastCheckMillis.get();
            if (now - prev < intervalMillis || !lastCheckMillis.compareAndSet(prev, now)) {
                return;
            }
        } else {
            lastCheckMillis.set(now);
        }

        reloadMmdbIfNeeded(force);
        reloadAsnOverridesIfNeeded(force);
    }

    private void reloadMmdbIfNeeded(boolean force) {
        Path candidate = findMmdbFile();
        if (candidate == null) {
            return;
        }

        try {
            long mtime = Files.getLastModifiedTime(candidate).toMillis();
            long size = Files.size(candidate);
            if (!force
                    && readerRef.get() != null
                    && candidate.equals(loadedFile)
                    && mtime == loadedModifiedMillis
                    && size == loadedSize) {
                return;
            }

            synchronized (this) {
                if (!force
                        && readerRef.get() != null
                        && candidate.equals(loadedFile)
                        && mtime == loadedModifiedMillis
                        && size == loadedSize) {
                    return;
                }
                Reader newReader = new Reader(candidate.toFile(), Reader.FileMode.MEMORY);
                Metadata meta = newReader.getMetadata();
                log.infof("Loaded IPinfo Lite MMDB '%s' (type='%s', buildEpoch=%s)",
                        candidate.toAbsolutePath(), meta.databaseType(), meta.buildEpoch());

                // Reader.FileMode.MEMORY loads the entire MMDB into a heap byte[] and closes its file descriptor
                // during construction. Do NOT call oldReader.close() here: concurrent login threads may still be
                // mid-lookup on oldReader and closing it nulls its bufferHolderReference (use-after-close race).
                // Dropping the reference allows GC to reclaim it safely once in-flight lookups finish.
                readerRef.set(newReader);
                loadedFile = candidate;
                loadedModifiedMillis = mtime;
                loadedSize = size;
            }
        } catch (IOException e) {
            log.errorf(e, "Failed to load MMDB database file '%s'", candidate.toAbsolutePath());
        }
    }

    private void reloadAsnOverridesIfNeeded(boolean force) {
        Path overridesPath = resolveAsnOverridesFile();
        FileSignature newSig = signatureOf(overridesPath);

        if (!force
                && Objects.equals(overridesPath, loadedOverridesFile)
                && Objects.equals(newSig, loadedOverridesSig)) {
            return;
        }

        synchronized (this) {
            if (!force
                    && Objects.equals(overridesPath, loadedOverridesFile)
                    && Objects.equals(newSig, loadedOverridesSig)) {
                return;
            }

            if (FileSignature.MISSING.equals(newSig)) {
                Map<Long, IpInfoFileProvider.AsnOverride> previous = asnOverridesRef.getAndSet(Map.of());
                loadedOverridesFile = overridesPath;
                loadedOverridesSig = FileSignature.MISSING;
                if (!previous.isEmpty()) {
                    log.infof("Cleared GeoAware ASN overrides ('%s' no longer present)",
                            overridesPath != null ? overridesPath.toAbsolutePath() : "disabled");
                }
                return;
            }

            try {
                Map<Long, IpInfoFileProvider.AsnOverride> loaded = loadAsnOverrides(overridesPath);
                asnOverridesRef.set(loaded);
                loadedOverridesFile = overridesPath;
                loadedOverridesSig = newSig;
                log.infof("Loaded %d GeoAware ASN override(s) from '%s'",
                        loaded.size(), overridesPath.toAbsolutePath());
            } catch (IOException e) {
                log.warnf(e, "Failed to load GeoAware ASN overrides file '%s'; keeping previous overrides",
                        overridesPath.toAbsolutePath());
            }
        }
    }

    static Map<Long, IpInfoFileProvider.AsnOverride> loadAsnOverrides(Path file) throws IOException {
        if (file == null || !Files.isRegularFile(file) || !Files.isReadable(file)) {
            return Map.of();
        }
        long fileSize = Files.size(file);
        if (fileSize > MAX_OVERRIDES_FILE_BYTES) {
            log.warnf("Skipping ASN overrides file '%s' because size %d exceeds safety cap of %d bytes",
                    file.toAbsolutePath(), fileSize, MAX_OVERRIDES_FILE_BYTES);
            return Map.of();
        }

        Map<Long, IpInfoFileProvider.AsnOverride> result = new HashMap<>();
        int skipped = 0;
        boolean capped = false;
        boolean firstLine = true;
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (firstLine) {
                    firstLine = false;
                    if (!line.isEmpty() && line.charAt(0) == '\uFEFF') {
                        line = line.substring(1);
                    }
                }
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }

                List<String> cols = parseCsvColumns(trimmed);
                if (cols.size() < 2) {
                    skipped++;
                    continue;
                }

                String rawAsn = cols.get(0).trim();
                if (rawAsn.equalsIgnoreCase("asn")) {
                    continue; // Optional CSV header row
                }
                Long asn = AsnEntity.parseAsn(rawAsn);
                if (asn == null) {
                    skipped++;
                    continue;
                }

                String rawName = cols.get(1).trim();
                String rawDomain = cols.size() >= 3 ? cols.get(2).trim() : "";
                String asName = rawName.isEmpty()
                        ? null
                        : UserAgentEntity.truncate(rawName, AsnEntity.AS_NAME_MAX_LENGTH);
                String asDomain = rawDomain.isEmpty()
                        ? null
                        : UserAgentEntity.truncate(rawDomain, AsnEntity.AS_DOMAIN_MAX_LENGTH);
                if (asName == null && asDomain == null) {
                    skipped++;
                    continue;
                }

                if (!result.containsKey(asn) && result.size() >= MAX_OVERRIDES_ENTRIES) {
                    capped = true;
                    break;
                }
                result.put(asn, new IpInfoFileProvider.AsnOverride(asName, asDomain));
            }
        }

        if (skipped > 0) {
            log.warnf("Skipped %d invalid line(s) in ASN overrides file '%s'", skipped, file.toAbsolutePath());
        }
        if (capped) {
            log.warnf("ASN overrides file '%s' reached entry cap (%d); remaining lines ignored",
                    file.toAbsolutePath(), MAX_OVERRIDES_ENTRIES);
        }
        return Map.copyOf(result);
    }

    static List<String> parseCsvColumns(String line) {
        List<String> cols = new ArrayList<>(3);
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char ch = line.charAt(i);
            if (inQuotes) {
                if (ch == '"') {
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        current.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    current.append(ch);
                }
            } else {
                if (ch == '"') {
                    inQuotes = true;
                } else if (ch == ',') {
                    cols.add(current.toString());
                    current.setLength(0);
                } else {
                    current.append(ch);
                }
            }
        }
        cols.add(current.toString());
        return cols;
    }

    protected Path resolveAsnOverridesFile() {
        String raw = getAsnOverridesFile();
        if (raw == null || raw.isBlank()) {
            return null;
        }
        Path p = Path.of(raw.trim());
        return p.isAbsolute() ? p : Path.of(getDbPath()).resolve(p);
    }

    protected String getAsnOverridesFile() {
        return config != null
                ? config.get(ASN_OVERRIDES_FILE_CONFIG_PARAM, DEFAULT_ASN_OVERRIDES_FILE)
                : DEFAULT_ASN_OVERRIDES_FILE;
    }

    private static FileSignature signatureOf(Path path) {
        if (path == null || !Files.isRegularFile(path) || !Files.isReadable(path)) {
            return FileSignature.MISSING;
        }
        try {
            return new FileSignature(Files.getLastModifiedTime(path).toMillis(), Files.size(path));
        } catch (IOException e) {
            return FileSignature.MISSING;
        }
    }

    protected Path findMmdbFile() {
        String dbPath = getDbPath();
        String dbName = getDbName();
        Path dir = Path.of(dbPath);

        if (dbName != null && !dbName.isBlank()) {
            Path explicit = dir.resolve(dbName.trim());
            if (Files.isRegularFile(explicit) && Files.isReadable(explicit) && explicit.getFileName().toString().endsWith(MMDB_FILE_EXTENSION)) {
                return explicit;
            }
            log.warnf("MMDB database file not found or not readable at path: %s", explicit.toAbsolutePath());
            return null;
        }

        if (!Files.isDirectory(dir)) {
            log.warnf("MMDB directory does not exist: %s", dir.toAbsolutePath());
            return null;
        }

        try (Stream<Path> files = Files.list(dir)) {
            Path found = files
                    .filter(Files::isRegularFile)
                    .filter(Files::isReadable)
                    .filter(p -> p.getFileName().toString().endsWith(MMDB_FILE_EXTENSION))
                    .min(Comparator.comparing(p -> p.getFileName().toString()))
                    .orElse(null);
            if (found == null) {
                log.warnf("No .mmdb file found in directory: %s", dir.toAbsolutePath());
            }
            return found;
        } catch (IOException e) {
            log.errorf(e, "Failed to scan MMDB directory: %s", dir.toAbsolutePath());
            return null;
        }
    }

    protected String getDbName() {
        return config != null ? config.get(DB_NAME_CONFIG_PARAM) : null;
    }

    protected String getDbPath() {
        String defaultPath = resolveDefaultDbPath();
        return config != null ? config.get(DB_PATH_CONFIG_PARAM, defaultPath) : defaultPath;
    }

    protected long getReloadCheckIntervalSeconds() {
        return config != null
                ? config.getLong(RELOAD_CHECK_INTERVAL_PARAM, RELOAD_CHECK_INTERVAL_DEFAULT_SECONDS)
                : RELOAD_CHECK_INTERVAL_DEFAULT_SECONDS;
    }

    private static String resolveDefaultDbPath() {
        String homeDir = System.getProperty("kc.home.dir");
        Path base = (homeDir != null && !homeDir.isBlank()) ? Path.of(homeDir, "data") : Path.of(".");
        return base.resolve(PluginConstants.PLUGIN_NAME_LOWER_CASE).toString();
    }

    @Override
    public void close() {
        Reader current = readerRef.getAndSet(null);
        if (current != null) {
            closeQuietly(current);
        }
    }

    private static void closeQuietly(Reader reader) {
        try {
            reader.close();
        } catch (IOException e) {
            log.warn("Failed to close MMDB reader", e);
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
