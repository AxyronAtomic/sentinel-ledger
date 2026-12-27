pub mod middleware;
pub mod routes;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantContext {
    pub company_id: String,
    pub user_id: String,
    pub role: String,
    pub email: String,
}

impl TenantContext {
    /// Los roles operativos pueden crear incidentes, evidencias, revisiones y decisiones.
    pub fn can_write_operations(&self) -> bool {
        matches!(self.role.as_str(), "analista" | "administrador")
    }

    /// El aprobador puede aprobar o rechazar propuestas sin acceso a facturación.
    pub fn can_approve_proposals(&self) -> bool {
        matches!(self.role.as_str(), "aprobador" | "administrador")
    }

    /// Solo el administrador gestiona suscripciones, pagos y usuarios.
    pub fn can_manage_company(&self) -> bool {
        self.role == "administrador"
    }

    pub fn can_export(&self) -> bool {
        crate::schemas::postgres::is_valid_role(&self.role)
    }
}
