from typing import Dict, List, Optional
from .password_entry import PasswordEntry

class EntryMixin:

    _database: Dict[str, PasswordEntry]
    vault_unlocked: bool

    # ========= INTERACTIVE METHODS =========== #

    def add_entry(self, service: str, userid: str, password: str) -> None:
        """Adds an entry to the database"""
        self._validate_vault_unlocked()
        service = service.lower()
        self._validate_no_duplicate(service)
        entry                     = PasswordEntry(service, userid, password)
        self._database[service]   = entry

    def remove_entry(self, service: str) -> None:
        """Removes an entry from the database"""
        self._validate_vault_unlocked()
        self._validate_exists(service)        
        self._database.pop(service)

    def adjust_entry(self, service: str, userid: Optional[str] = None, password: Optional[str] = None) -> None:
        """Adjusts an entry in the database. Does so by removing the old, and adding the new."""
        self._validate_vault_unlocked()        
        old_entry           = self.get_entry(service) 

        if userid is None and password is None:
            raise ValueError('At least one of "userid" or "password" must be supplied when adjusting an entry.')        

        if userid is None:
            userid = old_entry.userid
        if password is None:
            password = old_entry.password    

        self.remove_entry(service)
        self.add_entry(service, userid, password)

    def get_entry(self, service: str) -> PasswordEntry:
        """return an entry using `service'. If this fails, a substring-search is executed (exception is thrown)"""
        self._validate_vault_unlocked()

        try:
            self._validate_exists(service)      
        
        except KeyError:
            self._validate_substr_exists(service)

        return self._database[service]
    
    def list_services(self) -> List[str]: 
        return sorted(self._database.keys())
    # ========== VALIDATION HELPER METHODS =========== #
    def _validate_vault_unlocked(self) -> None:
        if not self.vault_unlocked:
            raise ValueError('no database found. Have you unlocked it using `load_database()`?')

    def _validate_no_duplicate(self, service: str) -> None:
        if service.lower() in self._database:
            raise KeyError(f"Entry for '{service}' already exists. Use adjust_entry() to modify it.")

    def _validate_exists(self, service: str) -> None:
        if service.lower() not in self._database:
            raise KeyError(f"No entry found for service '{service}'.")
        
    def _validate_substr_exists(self, service: str) -> None:
        service = service.lower()
                
        matches = [
            key for key in self._database
            if service in key.lower()
        ]

        if matches:
            raise ValueError(f"Partial matc(es) found for service(s) {matches}. Please use this/these instead")

        else:
            raise KeyError(f"No entry found for service '{service}'.")