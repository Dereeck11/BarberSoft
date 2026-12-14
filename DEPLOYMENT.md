# Despliegue seguro de BarberSoft

## Uso local

En desarrollo puedes iniciar la app con `python app.py` y entrar por `http://127.0.0.1:5000`. El servidor integrado de Flask es solo para desarrollo; no publiques ese servidor directamente en Internet.

## Producción

- Ejecuta la app detrás de un servidor WSGI y un proxy inverso con TLS. El proxy debe redirigir HTTP a HTTPS y enviar `X-Forwarded-Proto` y `X-Forwarded-For`.
- Define `APP_ENV=production`, `FLASK_DEBUG=false`, `SESSION_COOKIE_SECURE=true` y `HSTS_ENABLED=true` después de confirmar que HTTPS funciona en el dominio.
- Define `SECRET_KEY` como un secreto aleatorio, persistente y exclusivo del despliegue. Guárdalo en el gestor de secretos del servidor; no lo incluyas en el repositorio.
- Configura `APP_CURRENCY_SYMBOL` para los cobros y `BUSINESS_NAME`, `BUSINESS_ADDRESS` y `BUSINESS_PHONE` para los recibos. Los datos impresos quedan vacíos si no se configuran; revisa estos valores antes de entregar comprobantes reales.
- Los listados principales muestran 20 registros por página. Los archivos CSV solo incluyen datos operativos y nunca contraseñas.
- Si hay exactamente un proxy de confianza entre el navegador y Flask, configura `TRUSTED_PROXY_HOPS=1`. Ajusta el número solo a proxies que controles y que limpien/reemplacen las cabeceras reenviadas.
- Mantén `TRUSTED_PROXY_HOPS=0` si Flask recibe directamente las conexiones HTTPS y no hay proxy confiable delante.

HSTS solo se envía cuando Flask reconoce que la solicitud llegó por HTTPS. La terminación TLS y la redirección inicial de HTTP a HTTPS pertenecen al proxy/servidor de despliegue.

## Respaldos en Windows

- Ejecuta `python backup_db.py` para crear un respaldo SQLite consistente en la carpeta `backups`.
- En este equipo quedó programada una tarea diaria a las 2:00 a. m. llamada **BarberSoft Daily Backup**. Si cambias la carpeta del proyecto, actualiza la acción de esa tarea para apuntar a la nueva ubicación. En otra computadora, crea una tarea diaria con `python.exe`, la ruta completa a `backup_db.py` como argumento y la carpeta del proyecto en **Iniciar en**.
- Se conservan 30 días de respaldos creados por este script. Puedes cambiarlo con `BARBERSOFT_BACKUP_RETENTION_DAYS` y dirigirlos a una ubicación distinta con `BARBERSOFT_BACKUP_DIR`. Conserva además una copia en otro disco o ubicación protegida; una copia en el mismo equipo no cubre una falla de ese equipo.
- Desde **Usuarios**, un administrador también puede descargar un respaldo inmediato.
- Para restaurar, detén BarberSoft primero y ejecuta `python restore_db.py "RUTA\AL\RESPALDO.db" --confirmar RESTAURAR`. El script valida la copia y guarda automáticamente el estado actual antes de sustituir la base. Reinicia BarberSoft al terminar.

Las copias contienen información personal y de ventas: protege la carpeta con permisos de Windows y no la publiques ni la guardes dentro de `static`.
