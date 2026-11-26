CREATE TABLE IF NOT EXISTS binary_comparison_batches (
    id CHAR(36) NOT NULL,
    source_task_id CHAR(36) NOT NULL,
    created_by BIGINT UNSIGNED NOT NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    request_sha256 BINARY(32) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_binary_comparison_batch_key (source_task_id, created_by, idempotency_key),
    CONSTRAINT fk_binary_comparison_batch_source FOREIGN KEY (source_task_id) REFERENCES tasks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS binary_comparison_batch_runs (
    batch_id CHAR(36) NOT NULL,
    run_id CHAR(36) NOT NULL,
    position INT UNSIGNED NOT NULL,
    PRIMARY KEY (batch_id, position),
    UNIQUE KEY uq_binary_comparison_batch_run (run_id),
    CONSTRAINT fk_binary_comparison_batch_runs_batch FOREIGN KEY (batch_id) REFERENCES binary_comparison_batches (id) ON DELETE CASCADE,
    CONSTRAINT fk_binary_comparison_batch_runs_run FOREIGN KEY (run_id) REFERENCES binary_comparisons (run_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS code_comparisons (
    id CHAR(36) NOT NULL,
    task_id CHAR(36) NOT NULL,
    created_by BIGINT UNSIGNED NOT NULL,
    result JSON NOT NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id),
    KEY idx_code_comparison_history (task_id, created_by, created_at),
    CONSTRAINT fk_code_comparison_task FOREIGN KEY (task_id) REFERENCES tasks (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
