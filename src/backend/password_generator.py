import random
import string

def password_generator(length: int, n_special_characters: int) -> str:
    if n_special_characters > length:
        raise ValueError("n_special_characters cannot exceed length")
    
    special_pool = [c for c in string.punctuation if c not in ('"', "'", "`")]
    special_chars = random.choices(special_pool, k=n_special_characters)
    regular_chars = random.choices(string.ascii_letters + string.digits, k=length - n_special_characters)
    
    password = special_chars + regular_chars
    random.shuffle(password)
    
    return "".join(password)