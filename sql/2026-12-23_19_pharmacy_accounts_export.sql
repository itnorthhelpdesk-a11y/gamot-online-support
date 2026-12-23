-- =====================================================================
-- EGOS: Export ng LAHAT ng pharmacy account para ma-monitor ng IT
-- Petsa: 2026-12-23
--
-- PROBLEMA: ang get_registered_pharmacies() ay APPROVED lang ang ibinabalik,
--   kaya sa export ay hindi kita ang staff na PENDING pa (hinihintay ang
--   Pharmacy Admin) o DEACTIVATED na.
--
-- AYOS: bagong read-only function na get_pharmacy_accounts_export():
--   isang row bawat pharmacy account (Pharmacy Admin at staff) na
--   PENDING / APPROVED / DEACTIVATED, may status, petsa ng registration,
--   huling login, at kung sino ang nag-approve (mula sa account_audit_trail).
--   Walang password/email. Walang binago sa data o sa ibang function.
--
-- ACCESS: ADMIN = lahat ng branch; BRANCH_ADMIN = sariling branch lang.
--   Ang branch ay mula sa prefix ng accreditation (P91/H91 = NORTH,
--   P92/H92 = SOUTH, P93/H93 = CENTRAL), pareho ng get_registered_pharmacies.
--
-- ROLLBACK: 2026-12-23_19_rollback.sql
-- =====================================================================

CREATE OR REPLACE FUNCTION public.get_pharmacy_accounts_export()
RETURNS JSON
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_caller public.users;
  result JSON;
BEGIN
  v_caller := _current_caller(ARRAY['ADMIN', 'BRANCH_ADMIN']);

  SELECT json_agg(row_to_json(t) ORDER BY t.branch, t.facility, t.accreditation_no,
                  (t.role = 'PHARMACY_ADMIN') DESC, t.username) INTO result
  FROM (
    SELECT p.accreditation_no, p.facility, p.branch, p.username, p.role, p.status,
           p.created_at, ll.last_at AS last_login, ap.performed_by_username AS approved_by
    FROM (
      SELECT accreditation_no, facility, username, role, status, created_at,
             CASE
               WHEN UPPER(accreditation_no) ~ '^[PH]91' THEN 'PRONCR NORTH'
               WHEN UPPER(accreditation_no) ~ '^[PH]92' THEN 'PRONCR SOUTH'
               WHEN UPPER(accreditation_no) ~ '^[PH]93' THEN 'PRONCR CENTRAL'
               ELSE UPPER(branch)
             END AS branch
      FROM users
      WHERE account_type = 'PHARMACY'
        AND status IN ('PENDING', 'APPROVED', 'DEACTIVATED')
        AND NULLIF(accreditation_no, '') IS NOT NULL
    ) p
    LEFT JOIN LATERAL (
      SELECT MAX(la.created_at) AS last_at
      FROM login_audit la
      WHERE UPPER(la.username) = UPPER(p.username)
        AND la.event = 'LOGIN_SUCCESS'
    ) ll ON TRUE
    LEFT JOIN LATERAL (
      SELECT a.performed_by_username
      FROM account_audit_trail a
      WHERE UPPER(a.username_affected) = UPPER(p.username)
        AND a.action = 'APPROVED'
      ORDER BY a.performed_at DESC
      LIMIT 1
    ) ap ON TRUE
    WHERE v_caller.role = 'ADMIN' OR p.branch = UPPER(COALESCE(v_caller.branch, '__NONE__'))
  ) t;

  RETURN COALESCE(result, '[]'::json);
END;
$$;
