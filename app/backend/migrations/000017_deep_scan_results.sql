SET @binaryscan_add_deep_scan_kind = (
    SELECT IF(COUNT(*) = 0, 'SELECT 1',
        'ALTER TABLE runs DROP CHECK chk_runs_kind_v2, ADD CONSTRAINT chk_runs_kind_v3 CHECK (kind IN (''scan'', ''archive_import'', ''trivy_scan'', ''native_decompile'', ''jvm_decompile'', ''pyc_decompile'', ''c_check'', ''java_check'', ''python_check'', ''binary_compare'', ''deep_scan''))')
    FROM information_schema.table_constraints
    WHERE constraint_schema = DATABASE() AND table_name = 'runs' AND constraint_name = 'chk_runs_kind_v2'
);
PREPARE binaryscan_add_deep_scan_kind FROM @binaryscan_add_deep_scan_kind;
EXECUTE binaryscan_add_deep_scan_kind;
DEALLOCATE PREPARE binaryscan_add_deep_scan_kind;

CREATE TABLE IF NOT EXISTS deep_scan_results (
    run_id CHAR(36) NOT NULL,
    result JSON NOT NULL,
    PRIMARY KEY (run_id),
    CONSTRAINT fk_deep_scan_results_run FOREIGN KEY (run_id) REFERENCES runs (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
