-- Run in psql with -v "chain_pem=$(cat /path/to/INSECURE-TEST-fullchain.pem)".
-- The temporary table and its indexes disappear when this session closes.
\set ON_ERROR_STOP on
CREATE TEMP TABLE pqc_probe_cert (
    pem_4096 varchar(4096),
    pem_text text,
    fingerprint bytea
);

\echo '  measuring the chain (terminal newline removed)'
SELECT octet_length(:'chain_pem') AS chain_bytes, 4096 AS varchar_limit;

\echo '  1. INSERT into varchar(4096)'
\set ON_ERROR_STOP off
INSERT INTO pg_temp.pqc_probe_cert (pem_4096) VALUES (:'chain_pem');
\set width_state :SQLSTATE
\set ON_ERROR_STOP on

\echo '  2. INSERT into text and compute a SHA-256 fingerprint'
INSERT INTO pg_temp.pqc_probe_cert (pem_text, fingerprint)
VALUES (:'chain_pem', sha256(convert_to(:'chain_pem', 'UTF8')));

\echo '  3. CREATE INDEX on the full PEM'
\set ON_ERROR_STOP off
CREATE INDEX ON pg_temp.pqc_probe_cert (pem_text);
\set index_state :SQLSTATE
\set ON_ERROR_STOP on

\echo '  4. CREATE INDEX on the stored fingerprint'
CREATE INDEX ON pg_temp.pqc_probe_cert (fingerprint);
SELECT octet_length(pem_text) AS stored_bytes, octet_length(fingerprint) AS fingerprint_bytes
FROM pg_temp.pqc_probe_cert WHERE pem_text IS NOT NULL;

\echo Size probe SQLSTATEs: :width_state :index_state
