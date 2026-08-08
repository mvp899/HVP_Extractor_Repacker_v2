@echo off
if "%~2"=="" (
 echo Uso: recover_names.bat "MIB_EN.hvp" "PASTA_DO_JOGO"
 pause
 exit /b 1
)
python "%~dp0hvp_tool.py" recover "%~1" "%~2"
pause
