from cryptography.fernet import Fernet, InvalidToken
import base64
import hashlib
import pandas as pd
from io import StringIO

class CryptographyMixin:     
    """
    Cryptography - mixin to PasswordDataBase

    Methods
    -------
    - `encrypt_data()`
    - `decrypt_data()`
    - `derive_key()`
    """
    def encrypt_data(self, df: pd.DataFrame, key: bytes) -> bytes:
        """
        encrypts data (input: pd.DataFrame) into encrypted bytes-data using
        the key.        
        """
        f           = Fernet(key)
        plaintext   = df.to_csv(sep="\t", index=False)
        encrypted   = f.encrypt(plaintext.encode("utf-8"))
        return encrypted
        
    def decrypt_data(self, encrypted: bytes, key: bytes) -> pd.DataFrame:
        """
        decrypts encrypted data using key (created based on password and salt).
        a wrong key will raise an exception.
        """
        f = Fernet(key)

        try:
            decrypted = f.decrypt(encrypted).decode("utf-8")

        except InvalidToken:
            raise ValueError("Wrong passphrase or corrupted database")

        df = pd.read_csv(StringIO(decrypted), sep="\t")
        return df
            
    def derive_key(self, password: str, salt: bytes) -> bytes:
        """
        based on password and salt, returns the key used for decryption
        """
        key = hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=32
        )
        return base64.urlsafe_b64encode(key)      
