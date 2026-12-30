#!/bin/bash
# =============================================================================
# Sentinel Ledger - Script de compilación para producción
# =============================================================================
# Uso: ./scripts/deploy-prod.sh
# No guarda secretos en el script: exporta las variables en tu entorno o
# cárgalas desde .env.production fuera del control de versiones.
# =============================================================================

set -euo pipefail

echo "🚀 Sentinel Ledger - Preparación de producción"
echo "================================================"

if ! command -v cargo &> /dev/null; then
    echo "❌ Error: Cargo no encontrado. Instala Rust primero."
    exit 1
fi

: "${DATABASE_URL:?Define DATABASE_URL}"
: "${JWT_SECRET:?Define JWT_SECRET (mínimo 32 caracteres)}"
: "${FORENSIC_SEAL_KEY:?Define FORENSIC_SEAL_KEY (mínimo 32 caracteres)}"
export ENVIRONMENT="${ENVIRONMENT:-production}"
export SENTINEL_LEDGER_ADDR="${SENTINEL_LEDGER_ADDR:-127.0.0.1:3000}"

if [ "${#JWT_SECRET}" -lt 32 ]; then
    echo "❌ JWT_SECRET debe tener al menos 32 caracteres."
    exit 1
fi
if [ "${#FORENSIC_SEAL_KEY}" -lt 32 ]; then
    echo "❌ FORENSIC_SEAL_KEY debe tener al menos 32 caracteres."
    exit 1
fi

echo "📦 Ejecutando migraciones de PostgreSQL..."
cargo run --release -p backend -- --migrate

echo "📦 Compilando en modo release..."
cargo build --release -p backend

echo "✅ Compilación exitosa"
echo "Inicia el servidor con:"
echo "   ENVIRONMENT=production DATABASE_URL=... JWT_SECRET=... ./target/release/backend"
echo "Endpoints de salud: /health y /metrics"
