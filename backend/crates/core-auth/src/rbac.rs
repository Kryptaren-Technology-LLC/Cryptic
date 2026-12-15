//! Tenant-scoped permission catalogue and checks.

pub const USERS_READ: &str = "users.read";
pub const USERS_WRITE: &str = "users.write";
pub const ROLES_READ: &str = "roles.read";
pub const ROLES_WRITE: &str = "roles.write";
pub const DEVICES_READ: &str = "devices.read";
pub const DEVICES_APPROVE: &str = "devices.approve";
pub const DEVICES_REVOKE: &str = "devices.revoke";
pub const SERVICES_READ: &str = "services.read";
pub const SERVICES_WRITE: &str = "services.write";
pub const SERVICES_CONNECT: &str = "services.connect";
pub const AUDIT_READ: &str = "audit.read";
pub const ORG_ADMIN: &str = "org.admin";

/// Every permission seeded into the `permissions` table.
pub const ALL: &[&str] = &[
    USERS_READ,
    USERS_WRITE,
    ROLES_READ,
    ROLES_WRITE,
    DEVICES_READ,
    DEVICES_APPROVE,
    DEVICES_REVOKE,
    SERVICES_READ,
    SERVICES_WRITE,
    SERVICES_CONNECT,
    AUDIT_READ,
    ORG_ADMIN,
];

/// `is_org_admin` implies every permission; otherwise `required` must be granted.
pub fn has_permission(granted: &[String], is_org_admin: bool, required: &str) -> bool {
    if is_org_admin {
        return true;
    }
    granted.iter().any(|perm| perm == required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_has_twelve_unique_permissions() {
        assert_eq!(ALL.len(), 12);
        let mut sorted = ALL.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 12);
    }

    #[test]
    fn org_admin_implies_everything() {
        for perm in ALL {
            assert!(has_permission(&[], true, perm));
        }
        assert!(has_permission(&[], true, "some.future.permission"));
    }

    #[test]
    fn granted_permission_is_allowed() {
        let granted = vec![USERS_READ.to_string(), DEVICES_APPROVE.to_string()];
        assert!(has_permission(&granted, false, USERS_READ));
        assert!(has_permission(&granted, false, DEVICES_APPROVE));
    }

    #[test]
    fn absent_permission_is_denied() {
        let granted = vec![USERS_READ.to_string()];
        assert!(!has_permission(&granted, false, USERS_WRITE));
        assert!(!has_permission(&[], false, USERS_READ));
        assert!(!has_permission(&granted, false, ORG_ADMIN));
    }
}
