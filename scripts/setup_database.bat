@echo off
echo Setting up database schema...
psql -U cps_user -d cps_data -f "%~dp0..\sql\database_setup.sql"
echo Database setup complete! 