-- 維護時段第二期：時段內發現需要重新開機就自動重新開機
ALTER TABLE maintenance_windows ADD COLUMN auto_reboot BOOLEAN NOT NULL DEFAULT false;
