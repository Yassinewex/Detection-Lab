# Asks Windows to delete a backup that does not exist. The real ones are not touched.
& vssadmin.exe delete shadows '/shadow={00000000-0000-0000-0000-000000000000}' /quiet
exit 0
