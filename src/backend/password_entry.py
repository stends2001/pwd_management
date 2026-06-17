from dataclasses import dataclass

@dataclass 
class PasswordEntry:
    """
    single entry in the PasswordDataBasse
    """
    service:    str 
    userid:     str 
    password:   str

    def __str__(self) -> str:
        representation = f"<{self.__class__.__name__}(\n" 
        representation += f"    service:    {self.service}\n"
        representation += f"    userid:     {self.userid}\n"
        representation += f"    password:   {self.password}\n"
        representation += ")>"

        return representation
    
    def __repr__(self) -> str:
        """I know... I don't care"""
        return str(self)