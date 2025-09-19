-- Insert Roles (safe for multiple runs)
INSERT INTO roles (role_name) VALUES ('ROLE_USER') ON CONFLICT DO NOTHING;
INSERT INTO roles (role_name) VALUES ('ROLE_ADMIN') ON CONFLICT DO NOTHING;

-- Insert User (jai) with BCrypt password
INSERT INTO users (username, password, enabled)
VALUES (
    'jai',
    '$2a$10$VxN7xX/nrjKjcLHL4n0fCu0DgK3xqF8oG0QzOrpE9OZb8AZ3dC2aK', -- password123
    true
) ON CONFLICT DO NOTHING;

-- Assign Role to User (jai -> ROLE_USER)
INSERT INTO user_roles (user_id, role_id)
VALUES (
    (SELECT id FROM users WHERE username = 'jai'),
    (SELECT id FROM roles WHERE role_name = 'ROLE_USER')
) ON CONFLICT DO NOTHING;
