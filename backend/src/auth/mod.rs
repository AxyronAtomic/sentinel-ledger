pub mod middleware;
pub mod routes;

use serde::{Deserialize, Serialize};

pub const PERM_INCIDENTS_WRITE: &str = "incidents.write";
pub const PERM_PROPOSALS_APPROVE: &str = "proposals.approve";
pub const PERM_COMPANY_MANAGE: &str = "company.manage";
pub const PERM_DATA_EXPORT: &str = "data.export";
pub const PERM_AUDIT_READ: &str = "audit.read";

pub const ALL_PERMISSIONS: &[&str] = &[
    PERM_INCIDENTS_WRITE,
    PERM_PROPOSALS_APPROVE,
    PERM_COMPANY_MANAGE,
    PERM_DATA_EXPORT,
    PERM_AUDIT_READ,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantContext {
    pub company_id: String,
    pub user_id: String,
    pub role: String,
    pub email: String,
    #[serde(default)]
    pub permissions: Vec<String>,
}

impl TenantContext {
    pub fn default_permissions(role: &str) -> Vec<String> {
        match role {
            "administrador" => vec![
                PERM_INCIDENTS_WRITE.to_string(),
                PERM_PROPOSALS_APPROVE.to_string(),
                PERM_COMPANY_MANAGE.to_string(),
                PERM_DATA_EXPORT.to_string(),
                PERM_AUDIT_READ.to_string(),
            ],
            "analista" => vec![
                PERM_INCIDENTS_WRITE.to_string(),
                PERM_DATA_EXPORT.to_string(),
            ],
            "aprobador" => vec![
                PERM_PROPOSALS_APPROVE.to_string(),
                PERM_DATA_EXPORT.to_string(),
            ],
            _ => vec![PERM_DATA_EXPORT.to_string()],
        }
    }

    pub fn from_role(company_id: String, user_id: String, role: String, email: String) -> Self {
        let permissions = Self::default_permissions(&role);
        Self {
            company_id,
            user_id,
            role,
            email,
            permissions,
        }
    }

    pub fn with_permissions(
        company_id: String,
        user_id: String,
        role: String,
        email: String,
        custom_permissions: Option<Vec<String>>,
    ) -> Self {
        let permissions = match custom_permissions {
            Some(values) if !values.is_empty() => values,
            _ => Self::default_permissions(&role),
        };
        Self {
            company_id,
            user_id,
            role,
            email,
            permissions,
        }
    }

    pub fn has_permission(&self, permission: &str) -> bool {
        self.permissions.iter().any(|value| value == permission)
    }

    pub fn can_write_operations(&self) -> bool {
        self.has_permission(PERM_INCIDENTS_WRITE)
    }

    pub fn can_approve_proposals(&self) -> bool {
        self.has_permission(PERM_PROPOSALS_APPROVE)
    }

    pub fn can_manage_company(&self) -> bool {
        self.has_permission(PERM_COMPANY_MANAGE)
    }

    pub fn can_export(&self) -> bool {
        self.has_permission(PERM_DATA_EXPORT)
    }
}
