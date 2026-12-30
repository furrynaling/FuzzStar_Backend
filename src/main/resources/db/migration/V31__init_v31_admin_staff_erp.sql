-- V31: Admin Staff / Mini ERP Directory (onboarding, offboarding, staff profile)

CREATE TABLE IF NOT EXISTS admin_staff (
    id BIGINT PRIMARY KEY,
    user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(128) NOT NULL DEFAULT '',
    department VARCHAR(128) NOT NULL DEFAULT '',
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    note VARCHAR(500) NOT NULL DEFAULT '',
    offboard_reason VARCHAR(500) NOT NULL DEFAULT '',
    handover_note VARCHAR(500) NOT NULL DEFAULT '',
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    left_at TIMESTAMPTZ,
    created_by BIGINT,
    updated_by BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_admin_staff_status ON admin_staff (status);
CREATE INDEX IF NOT EXISTS idx_admin_staff_user ON admin_staff (user_id);
