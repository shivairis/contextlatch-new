import unittest

from backend.storage import database_engine, postgres_sql


class PostgresStorageAdapterTests(unittest.TestCase):
    def test_database_engine_is_explicit(self):
        self.assertEqual(database_engine("postgresql://db/service"), "postgresql")
        self.assertEqual(database_engine(None), "sqlite")

    def test_schema_and_insert_translation(self):
        self.assertIn("BIGSERIAL PRIMARY KEY", postgres_sql(
            "CREATE TABLE cl_events (event_id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL)"
        ))
        self.assertEqual(
            postgres_sql("INSERT OR IGNORE INTO cl_schema_migrations(version) VALUES(?)"),
            "INSERT INTO cl_schema_migrations(version) VALUES(%s) ON CONFLICT DO NOTHING",
        )

    def test_sqlite_query_compatibility_translation(self):
        self.assertEqual(postgres_sql("SELECT * FROM cl_events LIMIT -1 OFFSET 20"),
                         "SELECT * FROM cl_events LIMIT ALL OFFSET 20")
        self.assertEqual(postgres_sql("SELECT strftime('%Y-%m-%d',created_at,'unixepoch') AS day FROM cl_events"),
                         "SELECT to_char(to_timestamp(created_at), 'YYYY-MM-DD') AS day FROM cl_events")
        query = "SELECT name FROM cl_org_apps ORDER BY lower(name)"
        self.assertEqual(postgres_sql(query), query)
        self.assertEqual(postgres_sql("PRAGMA table_info(cl_sessions)"),
                         "SELECT column_name AS name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='cl_sessions'")

    def test_schema_inspection_rejects_expression(self):
        with self.assertRaises(ValueError):
            postgres_sql("PRAGMA table_info(cl_sessions); DROP TABLE cl_sessions")


if __name__ == "__main__":
    unittest.main()
