@echo off
chcp 65001 >nul
pushd "%~dp0"

echo ============================================
echo   TIENDA SANTA CLARA - EN INTERNET (GRATIS)
echo ============================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: No se encontro Python. Instalalo desde python.org
    pause
    exit /b 1
)

echo [1/2] Abriendo el servidor de la tienda...
echo      En la ventana que se abre aparecera tu CONTRASENA del menu
echo      la primera vez. Guardala y no cierres esa ventana.
start "Tienda Santa Clara - Servidor" cmd /k "python app.py"

timeout /t 3 /nobreak >nul

echo [2/2] Abriendo el tunel de Cloudflare...
where cloudflared >nul 2>&1
if errorlevel 1 (
    if not exist "cloudflared.exe" (
        echo.
        echo No se encontro cloudflared.
        echo 1) Descarga cloudflared.exe desde:
        echo    https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
        echo 2) Copialo en esta misma carpeta: %~dp0
        echo 3) Vuelve a hacer doble clic en este archivo.
        echo.
        echo Mientras tanto la tienda funciona en: http://localhost:8000
        pause
        exit /b 0
    )
)

start "Tienda Santa Clara - Tunel" cmd /k "cloudflared.exe tunnel --url http://localhost:8000"

echo.
echo Listo. En la ventana del tunel aparecera una direccion
echo https://xxxx.trycloudflare.com -> esa es tu tienda en internet.
echo.
echo Para cerrar todo, cierra las dos ventanas negras.
pause
