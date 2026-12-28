-- Antes de restaurar la restricción anterior, los aprobadores vuelven a lector.
UPDATE users SET role = 'lector' WHERE role = 'aprobador';
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users
    ADD CONSTRAINT users_role_check
    CHECK (role IN ('lector', 'analista', 'administrador'));
