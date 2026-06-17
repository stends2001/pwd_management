from typing import Dict
import pandas as pd
import os 
import pathlib
from getpass import getpass
import sys
from .database_manager import EntryMixin
from .vault import VaultManagementMixin
from .encryption import CryptographyMixin
from .password_entry import PasswordEntry
    
class PasswordDataBase(EntryMixin, 
                       CryptographyMixin, 
                       VaultManagementMixin):
    
    """
    Main Password-Database-Management class
    Got some mixins that do the heavy lifting.
    
    Examples
    --------
    #### Loading existing passwords
    >>> db = PasswordDataBase()
    >>> db.load_database()
    >>> db.get_entry("anaconda")
    >>> db.adjust_entry()

    #### Adjusting a password
    >>> db = PasswordDataBase()
    >>> db.load_database()
    >>> db.adjust_entry('some-service', password = 'smth-else')     # adjust password
    >>> db.adjust_entry('some-service', userid   = 'new-id')        # adjust userid

    See Also
    --------
    #### Data-containers
    PasswordEntry
        A single entry into the database.
    
    #### Mixins
    EntryMixin
        Deals with the getting, removing, adjusting and adding of PasswordEntry
    CryptographyMixin
        Deals with the encrypting and decrypting of the data
    VaultMixin
        Deals with the vault-management
    """
    vault_unlocked: bool = False

    def __init__(self):
        self._database: Dict[str, PasswordEntry]= {}
        self.max_attempts:       int  = 3

        self.vault_name = getpass("Enter vault-name: ")
        self.setup_paths()

        if self.does_vault_exist:

            if self.does_database_exist:
                self.passphrase                 = getpass("Enter passphrase: ")
                self.load_database()

            else:
                self._create_new_vault()

        else:
            pathlib.Path(self.vault_path).mkdir()
            print('vault directory created')

    def __len__(self) -> int:
        return len(self._database)

    # =========== DATABASE MANAGEMENT ============ #
    def setup_paths(self) -> None:
        """sets relevant path attributes"""
        self.vault_path:         str  = os.path.join(pathlib.Path(__file__).parent.parent, '_vault')
        self.database_path:      str  = os.path.join(self.vault_path, self.vault_name + '.json')
        self.database_copy_path: str  = os.path.join(self.vault_path, self.vault_name + '_copy.json')         

    def _create_new_vault(self) -> None:
        statement = f'no vault {self.vault_name} found. Do you wish to set it up [Y/N]?\n'
        
        while True:
            try:
                textinput = getpass(statement)

                if textinput.upper() not in ['Y', 'N']:
                    raise ValueError('please supply "Y" or "N"')
                
                if textinput.upper() == 'N':
                    print('Exiting.')
                    sys.exit(0)        # kills the process right here

                else:
                    self.vault_unlocked = True
                    print(f'vault {self.vault_name} initiated')

                break    

            except ValueError as e:
                print(e)

    def load_database(self):

        if self.vault_unlocked:
            raise ValueError(f'vault {self.vault_name} is already loaded.')

        if not self.does_database_exist:
            raise FileNotFoundError('no database found')
        
        decrypted_data = None

        for attempt in range(self.max_attempts):
            try:
                salt, data     = self._open_vault()
                key            = self.derive_key(self.passphrase, salt)
                decrypted_data = self.decrypt_data(data, key)
                break
            except ValueError:
                remaining = self.max_attempts - attempt - 1
                if remaining > 0:
                    print(f"Wrong passphrase. {remaining} attempt(s) left.")
                    self.passphrase = getpass("Enter passphrase: ")
                else:
                    raise ValueError("Too many failed attempts.")
                
        self.vault_unlocked = True
        print(f'Vault {self.vault_name} unlocked')
        
        if decrypted_data is None:
            raise ValueError('decrypted_data shouldnt be None here')

        for service, userid, password in decrypted_data.itertuples(index=False, name=None):
            self._database[service] = PasswordEntry(service, userid, password)

    def save_database(self):
        """
        Save database

        If file already exists, then we first make a copy, save, and remove the copy.
        If the file does not exist, we simply save.
        """
        if not self.does_database_exist:
            passphrase, salt  = self._setup_new_vault()

        else:
            self._make_local_copy() 
            salt, _     = self._open_vault()
            passphrase  = self.passphrase

        key             = self.derive_key(passphrase, salt)
        encrypted_data  = self.encrypt_data(self._make_df(), key)
        self._write_vault(salt, encrypted_data)

        if self.does_database_copy_exist:           
            self._remove_local_copy()

        print(f'Vault {self.vault_name} saved')

    def change_passphrase(self) -> None:
        """adjust password"""
        if not self.does_database_exist:
            raise ValueError('no database found. Cant change passphrase. For setting initial password, run `save_database()`.')

        if not self._database:
            raise ValueError('database not loaded. Call load_database() before changing the passphrase.')
        
        new_passphrase, new_salt= self._setup_new_vault()
        key                 = self.derive_key(new_passphrase, new_salt)
        encrypted_data      = self.encrypt_data(self._make_df(), key)
        
        self._make_local_copy()
        self._write_vault(new_salt, encrypted_data)
        self._remove_local_copy()
        
        self.passphrase = new_passphrase

    # =========== HIDDEN METHODS ========== #
    def _make_df(self) -> pd.DataFrame:
        """make df of `self._database"""
        df = pd.DataFrame([
            (e.service, e.userid, e.password)
            for e in self._database.values()
        ], columns=["service", "userid", "password"])
        return df

    def __repr__(self) -> str:
        representation = f'<{self.__class__.__name__}(N = {len(self)}' + ")>"
        return representation
