-- ROLLBACK ng 2026-12-23_19_pharmacy_accounts_export.sql
-- Tinatanggal lang ang bagong function; walang ibang binago ang SQL 19.
-- Pagkatapos nito, babalik ang Export Excel sa error hanggang ibalik ang lumang index.html.
DROP FUNCTION IF EXISTS public.get_pharmacy_accounts_export();
