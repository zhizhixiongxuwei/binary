SET @binaryscan_add_comparison_kind = (
    SELECT IF(COUNT(*) = 0, 'SELECT 1',
        'ALTER TABLE runs DROP CHECK chk_runs_kind, ADD CONSTRAINT chk_runs_kind_v2 CHECK (kind IN (''scan'', ''archive_import'', ''trivy_scan'', ''native_decompile'', ''jvm_decompile'', ''pyc_decompile'', ''c_check'', ''java_check'', ''python_check'', ''binary_compare''))')
    FROM information_schema.table_constraints
    WHERE constraint_schema = DATABASE() AND table_name = 'runs' AND constraint_name = 'chk_runs_kind'
);
PREPARE binaryscan_add_comparison_kind FROM @binaryscan_add_comparison_kind;
EXECUTE binaryscan_add_comparison_kind;
DEALLOCATE PREPARE binaryscan_add_comparison_kind;

CREATE TABLE IF NOT EXISTS binary_comparisons (
    run_id CHAR(36) NOT NULL,
    target_task_id CHAR(36) NOT NULL,
    target_blob_id CHAR(36) NOT NULL,
    target_name VARCHAR(512) NOT NULL,
    result JSON NULL,
    PRIMARY KEY (run_id),
    KEY idx_binary_comparisons_target_blob (target_blob_id),
    CONSTRAINT fk_binary_comparisons_run FOREIGN KEY (run_id) REFERENCES runs (id) ON DELETE CASCADE,
    CONSTRAINT fk_binary_comparisons_target_blob FOREIGN KEY (target_blob_id) REFERENCES blobs (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
