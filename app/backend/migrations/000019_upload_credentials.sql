CREATE TABLE IF NOT EXISTS upload_credentials (
    id CHAR(36) NOT NULL,
    owner_id BIGINT UNSIGNED NOT NULL,
    token_hash BINARY(32) NOT NULL,
    name VARCHAR(120) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_upload_credentials_hash (token_hash),
    KEY idx_upload_credentials_owner (owner_id, created_at, id),
    CONSTRAINT fk_upload_credentials_owner FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
