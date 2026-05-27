-- Watcher Security Module - Manual Uninstall Script
--
-- WARNING: This script permanently drops all Watcher Security data.
-- This file is NEVER auto-run. It exists only for manual cleanup via
-- Supabase Studio, pgweb, or psql when you want to fully remove the module.
--
-- Run in this order to respect foreign key constraints:
--   1. watcher_evidence (references watcher_incidents)
--   2. watcher_playbooks
--   3. watcher_nist_scores
--   4. watcher_incidents

DROP TABLE IF EXISTS watcher_evidence CASCADE;
DROP TABLE IF EXISTS watcher_playbooks CASCADE;
DROP TABLE IF EXISTS watcher_nist_scores CASCADE;
DROP TABLE IF EXISTS watcher_incidents CASCADE;
