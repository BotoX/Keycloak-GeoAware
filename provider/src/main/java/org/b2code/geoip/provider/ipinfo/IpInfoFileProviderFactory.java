package org.b2code.geoip.provider.ipinfo;

import java.io.File;
import java.io.IOException;

import org.apache.commons.io.FileUtils;
import org.b2code.PluginConstants;
import org.b2code.ServerInfoAwareFactory;
import org.b2code.geoip.provider.GeoIpProviderFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.quarkus.runtime.Environment;

import com.google.auto.service.AutoService;
import com.maxmind.db.Metadata;
import com.maxmind.db.Reader;

import lombok.extern.jbosslog.JBossLog;

@JBossLog
@AutoService(GeoIpProviderFactory.class)
public class IpInfoFileProviderFactory extends ServerInfoAwareFactory implements GeoIpProviderFactory {

    public static final String PROVIDER_ID = "ipinfo-file";

    public static final String MMDB_FILE_EXTENSION = ".mmdb";

    private static final String DB_PATH_CONFIG_PARM = "dbPath";
    private static final String DB_PATH_DEFAULT = Environment.getDataDir().orElse(".") + File.separator
            + PluginConstants.PLUGIN_NAME_LOWER_CASE;

    private static final String DB_NAME_CONFIG_PARM = "dbName";

    private Config.Scope config;

    protected Reader reader;

    @Override
    public IpInfoFileProvider create(KeycloakSession keycloakSession) {
        log.tracef("Creating new %s", IpInfoFileProviderFactory.class.getSimpleName());
        return new IpInfoFileProvider(keycloakSession, reader);
    }

    public Reader createReader() {
        log.trace("Creating new Maxmind file reader");
        File database = findMmdbFile();
        if (database == null || !database.exists() || !database.canRead()) {
            log.errorf("Maxmind database file not found or not readable at path: %s", getDbPath());
            return null;
        }
        try {
            Reader newReader = new Reader(database);
            Metadata meta = newReader.getMetadata();
            log.infof("Loaded Database '%s' (built at %s)", meta.databaseType(), meta.buildEpoch());
            return newReader;
        } catch (IOException e) {
            log.error("Failed to create Maxmind database reader", e);
            return null;
        }
    }

    @Override
    public void init(Config.Scope config) {
        this.config = config;
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        this.reader = createReader();
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    protected String getDbName() {
        return config.get(DB_NAME_CONFIG_PARM);
    }

    protected String getDbPath() {
        return config.get(DB_PATH_CONFIG_PARM, DB_PATH_DEFAULT);
    }

    protected File findMmdbFile() {
        String dbName = getDbName();
        String dbPath = getDbPath();

        if (dbName != null && !dbName.isBlank()) {
            File dbFile = new File(dbPath, dbName);
            if (dbFile.exists() && dbFile.canRead() && dbFile.getName().endsWith(MMDB_FILE_EXTENSION)) {
                return dbFile;
            }
            log.warnf("Maxmind database file not found or not readable at path: %s", dbFile.getAbsolutePath());
            return null;
        }

        File dir = new File(dbPath);
        if (!dir.isDirectory()) {
            return null;
        }

        File foundFile = FileUtils.listFiles(dir, new String[] { MMDB_FILE_EXTENSION.substring(1) }, false).stream()
                .findFirst().orElse(null);
        if (foundFile == null) {
            log.warnf("No Maxmind database file found in directory: %s", dir.getAbsolutePath());
        }
        return foundFile;
    }

    @Override
    public void close() {
        try {
            if (this.reader != null) {
                if (this.reader instanceof Reader reader) {
                    reader.close();
                }
            }
        } catch (IOException e) {
            log.warn("Failed to close Maxmind reader", e);
        }
    }
}
