-- 維護時段第三期：把時段的開始時間寫成 Windows Update 的排程安裝
ALTER TABLE maintenance_windows ADD COLUMN applies_updates BOOLEAN NOT NULL DEFAULT false;
-- 排程的套用結果，與更新原則分開；NULL 是沒有排程或還沒回報
ALTER TABLE update_policy_status ADD COLUMN schedule_state TEXT;
ALTER TABLE update_policy_status ADD COLUMN schedule_detail TEXT NOT NULL DEFAULT '';
