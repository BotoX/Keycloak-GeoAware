package org.b2code.persistence;

import org.b2code.persistence.entity.AsnEntity;
import org.b2code.persistence.entity.LoginRecordEntity;
import org.b2code.persistence.entity.UserAgentEntity;
import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

import java.util.List;

public class EntityProvider implements JpaEntityProvider {

    @Override
    public List<Class<?>> getEntities() {
        return List.of(
                UserAgentEntity.class,
                AsnEntity.class,
                LoginRecordEntity.class
        );
    }

    @Override
    public String getChangelogLocation() {
        return "META-INF/db/changelog/geoaware-changelog.xml";
    }

    @Override
    public String getFactoryId() {
        return EntityProviderFactory.ID;
    }

    @Override
    public void close() {
        // NOOP
    }
}
