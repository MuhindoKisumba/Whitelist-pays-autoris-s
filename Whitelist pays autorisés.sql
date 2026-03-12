/* =====================================================
    WHITELIST PAYS AUTORISES
   Accès uniquement depuis pays autorisés
===================================================== */

-------------------------------------------------------
-- 1 Table pays autorisés
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS allowed_countries (
    country_code TEXT PRIMARY KEY,
    country_name TEXT
);

-- Exemple whitelist
INSERT INTO allowed_countries VALUES
('CD','Democratic Republic of Congo'),
('RW','Rwanda'),
('UG','Uganda')
ON CONFLICT DO NOTHING;

-------------------------------------------------------
-- 2 Fonction récupérer pays depuis IP
-------------------------------------------------------

CREATE OR REPLACE FUNCTION get_country_from_ip(ip TEXT)
RETURNS TEXT AS $$
DECLARE
    result JSON;
    country TEXT;
BEGIN

    IF ip IS NULL THEN
        RETURN 'UNKNOWN';
    END IF;

    result := maxmind_lookup(
        '/usr/share/GeoIP/GeoLite2-Country.mmdb',
        ip
    );

    country := result->'country'->>'iso_code';

    IF country IS NULL THEN
        RETURN 'UNKNOWN';
    END IF;

    RETURN country;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Vérifier si pays autorisé
-------------------------------------------------------

CREATE OR REPLACE FUNCTION is_country_allowed(country TEXT)
RETURNS BOOLEAN AS $$
DECLARE
    allowed BOOLEAN;
BEGIN

    SELECT EXISTS(
        SELECT 1
        FROM allowed_countries
        WHERE country_code = country
    ) INTO allowed;

    RETURN allowed;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 4 Sécurité géographique whitelist
-------------------------------------------------------

CREATE OR REPLACE FUNCTION geo_whitelist_security()
RETURNS TRIGGER AS $$
DECLARE
    ip TEXT;
    country TEXT;
BEGIN

    ip := NEW.client_addr;

    IF ip IS NULL THEN
        RETURN NEW;
    END IF;

    country := get_country_from_ip(ip);

    IF NOT is_country_allowed(country) THEN

        -- journaliser événement
        INSERT INTO audit_log(username, action, table_name, query, client_addr)
        VALUES (
            NEW.username,
            'COUNTRY_DENIED',
            'SECURITY',
            'Connexion depuis pays non autorise : ' || country,
            ip
        );

        -- blocage multi-firewall
        PERFORM block_ip_everywhere(
            ip,
            'Pays non autorise : ' || country
        );

    END IF;

    RETURN NEW;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 5 Trigger surveillance géographique
-------------------------------------------------------

DROP TRIGGER IF EXISTS geo_whitelist_monitor ON audit_log;

CREATE TRIGGER geo_whitelist_monitor
AFTER INSERT ON audit_log
FOR EACH ROW
EXECUTE FUNCTION geo_whitelist_security();

-------------------------------------------------------
-- 6 Vue monitoring sécurité
-------------------------------------------------------

CREATE OR REPLACE VIEW unauthorized_country_attempts AS
SELECT
    username,
    client_addr,
    query,
    date_action
FROM audit_log
WHERE action = 'COUNTRY_DENIED'
ORDER BY date_action DESC;

-------------------------------------------------------
-- 7 Vérification
-------------------------------------------------------

-- Voir tentatives refusées
-- SELECT * FROM unauthorized_country_attempts;

-- Voir whitelist
-- SELECT * FROM allowed_countries;
