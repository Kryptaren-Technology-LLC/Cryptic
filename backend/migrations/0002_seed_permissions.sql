INSERT INTO permissions (id, code, description) VALUES
    (gen_random_uuid(), 'users.read',        'List and inspect users'),
    (gen_random_uuid(), 'users.write',       'Create, suspend and reactivate users'),
    (gen_random_uuid(), 'roles.read',        'List roles and permissions'),
    (gen_random_uuid(), 'roles.write',       'Create roles and change role permissions'),
    (gen_random_uuid(), 'devices.read',      'List devices'),
    (gen_random_uuid(), 'devices.approve',   'Approve pending devices'),
    (gen_random_uuid(), 'devices.revoke',    'Revoke devices'),
    (gen_random_uuid(), 'services.read',     'List service targets'),
    (gen_random_uuid(), 'services.write',    'Create and modify service targets'),
    (gen_random_uuid(), 'services.connect',  'Request a VPN connection grant'),
    (gen_random_uuid(), 'audit.read',        'Read the audit log'),
    (gen_random_uuid(), 'org.admin',         'Full organization administration')
ON CONFLICT (code) DO NOTHING;
