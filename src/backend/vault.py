import os 
import json 
from typing import Tuple
from getpass import getpass
import base64 

class VaultManagementMixin: 
    """
    Vault-management - mixin to PasswordDataBase

    Methods
    -------
    - `encrypt_data()`
    - `decrypt_data()`
    - `derive_key()`    
    """
    vault_path:         str
    database_path:      str 
    database_copy_path: str   

    @property 
    def does_vault_exist(self) -> bool:
        return os.path.exists(self.vault_path)

    @property
    def does_database_exist(self) -> bool:
        return os.path.exists(self.database_path)
    
    @property            
    def does_database_copy_exist(self) -> bool:
        return os.path.exists(self.database_copy_path)        
    
    def _make_local_copy(self):
        """makes copy of passwords database"""
        # read original JSON
        with open(self.database_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # write copy
        with open(self.database_copy_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def _remove_local_copy(self):
        """removes copy of passwords database"""
        os.remove(self.database_copy_path)

    def _open_vault(self) -> Tuple[bytes, bytes]:
        """returns salt, data"""
        with open(self.database_path, "r") as f:
            vault = json.load(f)

        return base64.b64decode(vault["salt"]), base64.b64decode(vault["data"])  

    def _write_vault(self, salt: bytes, encrypted_data: bytes) -> None:      
        payload = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "data": base64.b64encode(encrypted_data).decode("utf-8")
        }

        with open(self.database_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def _setup_new_vault(self) -> Tuple[str, bytes]:
        """
        to be run once, and only once!
        only allowed when salt and file don't exist
        """
        pw              = getpass("Set passphrase: ")
        confirm         = getpass("Confirm passphrase: ")
        
        if pw != confirm:
            raise ValueError("Passphrases do not match.")        
        
        salt    = os.urandom(16)
        return pw, salt        