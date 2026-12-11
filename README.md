# CodeAlpha_LoginRegistrationSystem# CodeAlpha_LoginRegistrationSystem

A console-based **Login and Registration System** developed using C++.

The program allows users to create accounts and log in using a username and password. It validates user credentials, prevents duplicate usernames, and securely stores password hashes using PBKDF2-HMAC-SHA256 with randomly generated salts.

## Features

- User registration with username and password validation
- User login with credential verification
- Duplicate username detection
- Username validation (3-20 characters, letters, digits and underscores only)
- Password validation (8-64 characters, at least one letter and one digit)
- Password confirmation during registration
- Secure password storage using PBKDF2-HMAC-SHA256 with 100,000 iterations
- Random 16-byte salt generated for each user
- SHA-256 and HMAC-SHA256 hashing implementation
- Constant-time password hash comparison
- Individual user account files stored inside the `users` folder
- Error handling for invalid credentials and damaged account files

## How it works

The system provides three main menu options:

1. **Register:** Accepts a new username and password, validates the details, generates a random salt, derives a password hash and saves the account information.
2. **Login:** Reads the stored account details, derives a new hash using the entered password and saved salt, and compares it with the stored hash.
3. **Exit:** Closes the application.

### Password Security

The system uses the following process:

```text
User Password
     |
     v
Generate Random Salt
     |
     v
PBKDF2-HMAC-SHA256
(100,000 iterations)
     |
     v
Generate Password Hash
     |
     v
Store Salt + Hash
```

Passwords are never stored in plain text. Only the generated salt, password hash and iteration count are saved.

## Validation Rules

| Field | Requirements |
|-------|--------------|
| Username | 3-20 characters |
| Username characters | Letters, digits and underscores |
| Password | 8-64 characters |
| Password requirements | At least one letter and one digit |
| Registration | Password and confirmation must match |

Usernames are case-insensitive. For example, `Smriti` and `SMRITI` are treated as the same username.

## Technologies Used

- C++
- C++17
- SHA-256
- HMAC-SHA256
- PBKDF2 password-based key derivation
- File handling
- C++ Standard Library

## Build and Run

Requires a C++17-compatible compiler such as `g++`.

### Compile

```bash
g++ -std=c++17 -Wall -Wextra -o login login_system.cpp
```

### Windows (PowerShell)

```powershell
.\login.exe
```

### macOS / Linux

```bash
./login
```

## Sample Run

```text
====================================
     LOGIN & REGISTRATION SYSTEM
====================================

1. Register
2. Login
3. Exit

Choose an option: 1

--- Registration ---
Choose a username: smriti
Choose a password: smriti123
Confirm password: smriti123

Success: account 'smriti' created.
You can now log in.
```

### Login Example

```text
1. Register
2. Login
3. Exit

Choose an option: 2

--- Login ---
Username: smriti
Password: smriti123

Success: welcome, smriti!
You are logged in.
```

## Project Structure

```text
CodeAlpha_LoginRegistrationSystem/
│
├── login_system.cpp
├── README.md
│
└── users/
    └── smriti.txt
```

The `users` folder and individual account files are automatically created when a user registers.

## Author

Your Name

## Internship

CodeAlpha Internship Program
