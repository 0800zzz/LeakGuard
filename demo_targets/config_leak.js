// Archivo de configuración de ejemplo con fuga (SINTÉTICA) para la demo del SIEM.
// Ninguno de estos valores es real: son placeholders para que el scanner los detecte.

module.exports = {
  app: {
    port: 3000,
    env: "production",
    appName: "Consultorio Dental Online API"
  },
  aws: {
    region: "us-east-1",
    // CRITICAL: Clave IAM de AWS con permisos amplios expuesta en código
    accessKeyId: "AKIAIOSFODNN7EXAMPLE",
    secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
  },
  database: {
    // HIGH: Cadena de conexión a PostgreSQL productiva expuesta con contraseña
    connectionUri: "postgres://admin_prod:EXAMPLE_FAKE_PASSWORD@db-prod.internal:5432/consultorio_db",
    maxPoolSize: 20
  }
};
