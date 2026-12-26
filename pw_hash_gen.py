# Password hash generator for user password creation before register function

from werkzeug.security import generate_password_hash

password = input("Enter password: ")

# Generate salted password hash
password_hash = generate_password_hash(password, method="scrypt")

print("\nGenerated password hash:")
print(password_hash)