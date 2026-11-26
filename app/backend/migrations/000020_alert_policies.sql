CREATE TABLE IF NOT EXISTS alert_policies (
    id CHAR(36) NOT NULL,
    owner_id BIGINT UNSIGNED NOT NULL,
    current_version INT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    KEY idx_alert_policy_owner (owner_id, id),
    CONSTRAINT fk_alert_policy_owner FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS alert_policy_versions (
    policy_id CHAR(36) NOT NULL,
    version INT UNSIGNED NOT NULL,
    name VARCHAR(120) NOT NULL,
    enabled BOOLEAN NOT NULL,
    definition JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (policy_id, version),
    KEY idx_alert_policy_version_time (policy_id, created_at, version),
    CONSTRAINT fk_alert_version_policy FOREIGN KEY (policy_id) REFERENCES alert_policies (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS alert_events (
    run_id CHAR(36) NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    evaluated_at DATETIME(6) NULL,
    PRIMARY KEY (run_id),
    KEY idx_alert_events_pending (evaluated_at, created_at, run_id),
    CONSTRAINT fk_alert_event_run FOREIGN KEY (run_id) REFERENCES runs (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS alert_evaluations (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    run_id CHAR(36) NOT NULL,
    policy_id CHAR(36) NOT NULL,
    policy_version INT UNSIGNED NOT NULL,
    state VARCHAR(24) NOT NULL,
    evaluation JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    acknowledged_at DATETIME(6) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_alert_evaluation_version (run_id, policy_id, policy_version),
    KEY idx_alert_evaluation_policy (policy_id, state, id),
    CONSTRAINT fk_alert_evaluation_run FOREIGN KEY (run_id) REFERENCES alert_events (run_id) ON DELETE CASCADE,
    CONSTRAINT fk_alert_evaluation_version FOREIGN KEY (policy_id, policy_version)
        REFERENCES alert_policy_versions (policy_id, version) ON DELETE CASCADE,
    CONSTRAINT chk_alert_evaluation_state CHECK (state IN ('matched', 'no_match', 'insufficient_data'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
