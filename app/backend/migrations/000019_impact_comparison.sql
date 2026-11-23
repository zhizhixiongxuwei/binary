CREATE TABLE IF NOT EXISTS impact_comparisons (
 run_id CHAR(36) PRIMARY KEY,
 summary JSON NOT NULL,
 FOREIGN KEY(run_id) REFERENCES runs(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS impact_comparison_occurrences (
 run_id CHAR(36) NOT NULL,
 occurrence_id CHAR(64) NOT NULL,
 details JSON NOT NULL,
 PRIMARY KEY(run_id,occurrence_id),
 FOREIGN KEY(run_id) REFERENCES impact_comparisons(run_id) ON DELETE CASCADE,
 FOREIGN KEY(occurrence_id) REFERENCES vulnerability_occurrences(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
