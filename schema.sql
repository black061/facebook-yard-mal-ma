CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY,
 username VARCHAR(24) UNIQUE NOT NULL,
 email VARCHAR(254) UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role VARCHAR(20) NOT NULL DEFAULT 'member' CHECK(role IN ('owner','admin','moderator','vip','member')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 is_banned BOOLEAN NOT NULL DEFAULT FALSE,
 ban_until TIMESTAMPTZ,
 ban_reason TEXT,
 muted_until TIMESTAMPTZ,
 link_limit INTEGER NOT NULL DEFAULT 1 CHECK(link_limit BETWEEN 0 AND 50),
 ip_link_limit INTEGER NOT NULL DEFAULT 1 CHECK(ip_link_limit BETWEEN 0 AND 50)
);
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verification_required BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS account_tokens (
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash CHAR(64) NOT NULL UNIQUE,
 token_type VARCHAR(12) NOT NULL CHECK(token_type IN ('verify','reset')),
 expires_at TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS account_tokens_user_type ON account_tokens(user_id,token_type);
CREATE TABLE IF NOT EXISTS rooms (
 id BIGSERIAL PRIMARY KEY,
 name VARCHAR(60) NOT NULL,
 description VARCHAR(240) DEFAULT '',
 created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 is_locked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS messages (
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
 room_id BIGINT REFERENCES rooms(id) ON DELETE CASCADE,
 body VARCHAR(2000) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 deleted_at TIMESTAMPTZ,
 deleted_by BIGINT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS messages_room_time ON messages(room_id, created_at DESC);
CREATE INDEX IF NOT EXISTS messages_user_time ON messages(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS link_posts (
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
 room_id BIGINT REFERENCES rooms(id) ON DELETE SET NULL,
 url TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 ip_hash CHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS links_user_day ON link_posts(user_id, created_at);
CREATE INDEX IF NOT EXISTS links_ip_day ON link_posts(ip_hash, created_at);
CREATE TABLE IF NOT EXISTS moderation_logs (
 id BIGSERIAL PRIMARY KEY,
 actor_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
 target_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
 action VARCHAR(40) NOT NULL,
 details JSONB NOT NULL DEFAULT '{}'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO rooms(name,description) SELECT 'Genel Sohbet','Herkese açık topluluk sohbeti.'
WHERE NOT EXISTS (SELECT 1 FROM rooms);
