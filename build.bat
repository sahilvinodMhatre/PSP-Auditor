@echo off
echo ============================================
echo   Building PSP-Auditor...
echo ============================================
if not exist bin mkdir bin
javac -d bin src\pspauditor\*.java
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Build FAILED.
    exit /b 1
)
echo.
echo [OK] Build successful!
echo Run: java -cp bin pspauditor.PSPAuditor --help
