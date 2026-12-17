package org.b2code.geoip.ipinfo;

import com.google.auto.service.AutoService;
import com.maxmind.db.Metadata;
import com.maxmind.db.Reader;
import lombok.extern.jbosslog.JBossLog;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.geoip.GeoIpProvider;
import org.b2code.geoip.GeoIpProviderFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.timer.TimerProvider;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

@JBossLog
@AutoService(GeoIpProviderFactory.class)
public class IpInfoFileProviderFactory extends ServerInfoAwareFactory implements GeoIpProviderFactory {

    public static final String PROVIDER_ID = "ipinfo-file";
    public static final String MMDB_FILE_EXTENSION = ".mmdb";

    private static final String DB_PATH_CONFIG_PARAM = "dbPath";
    private static final String DB_NAME_CONFIG_PARAM = "dbName";
    private static final String RELOAD_CHECK_INTERVAL_PARAM = "reloadCheckIntervalSeconds";
    private static final long RELOAD_CHECK_INTERVAL_DEFAULT_SECONDS = 300L;

    private Config.Scope config;
    private final AtomicReference<Reader> readerRef = new AtomicReference<>();
    private final AtomicLong lastCheckMillis = new AtomicLong(0L);
    private volatile Path loadedFile;
    private volatile long loadedModifiedMillis = -1L;
    private volatile long loadedSize = -1L;

    @Override
    public GeoIpProvider create(KeycloakSession session) {
        return new IpInfoFileProvider(session, this::getReader);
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
