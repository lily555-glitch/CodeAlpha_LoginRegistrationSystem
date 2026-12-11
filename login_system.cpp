/*
 * Login and Registration System
 * -----------------------------
 * - Register: validates username and password, rejects duplicate usernames,
 *   and stores one file per user inside the "users" folder.
 * - Login: reads the user's file and verifies the password.
 *
 * Passwords are never stored. Each password gets a random salt and is run
 * through PBKDF2-HMAC-SHA256 (100,000 rounds). Only the salt and the
 * resulting hash are saved.
 *
 * Build (C++17 is needed for <filesystem>):
 *   g++ -std=c++17 -Wall -Wextra -o login login_system.cpp
 */

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace std;

typedef vector<uint8_t> Bytes;

const string USER_DIR = "users";
const int PBKDF2_ITERATIONS = 100000;
const size_t SALT_BYTES = 16;
const size_t MIN_USERNAME = 3;
const size_t MAX_USERNAME = 20;
const size_t MIN_PASSWORD = 8;
const size_t MAX_PASSWORD = 64;

// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

Bytes sha256(const Bytes &msg) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

    // Padding: a 1 bit, zeros, then the message length in bits (64-bit big-endian)
    Bytes data = msg;
    uint64_t bitLen = (uint64_t)msg.size() * 8;
    data.push_back(0x80);
    while (data.size() % 64 != 56) data.push_back(0x00);
    for (int i = 7; i >= 0; --i) data.push_back((uint8_t)(bitLen >> (i * 8)));

    for (size_t off = 0; off < data.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)data[off + 4 * i] << 24) |
                   ((uint32_t)data[off + 4 * i + 1] << 16) |
                   ((uint32_t)data[off + 4 * i + 2] << 8) |
                   (uint32_t)data[off + 4 * i + 3];
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    Bytes out(32);
    for (int i = 0; i < 8; ++i) {
        out[4 * i] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)h[i];
    }
    return out;
}

// HMAC-SHA256: a keyed hash built from SHA-256
Bytes hmacSha256(const Bytes &key, const Bytes &msg) {
    Bytes k = key;
    if (k.size() > 64) k = sha256(k);
    k.resize(64, 0x00);

    Bytes inner(64), outer(64);
    for (int i = 0; i < 64; ++i) {
        inner[i] = k[i] ^ 0x36;
        outer[i] = k[i] ^ 0x5c;
    }
    inner.insert(inner.end(), msg.begin(), msg.end());
    Bytes innerHash = sha256(inner);
    outer.insert(outer.end(), innerHash.begin(), innerHash.end());
    return sha256(outer);
}

// PBKDF2-HMAC-SHA256 with a 32-byte output. Repeating the HMAC many times
// makes each password guess expensive for an attacker.
Bytes pbkdf2HmacSha256(const string &password, const Bytes &salt, int iterations) {
    Bytes pw;
    for (char c : password) pw.push_back((uint8_t)c);

    Bytes block = salt;
    block.push_back(0x00);
    block.push_back(0x00);
    block.push_back(0x00);
    block.push_back(0x01);

    Bytes u = hmacSha256(pw, block);
    Bytes result = u;
    for (int i = 1; i < iterations; ++i) {
        u = hmacSha256(pw, u);
        for (size_t j = 0; j < result.size(); ++j) result[j] ^= u[j];
    }
    return result;
}

// ============================================================================
// Helpers
// ============================================================================
string toHex(const Bytes &b) {
    ostringstream os;
    os << hex << setfill('0');
    for (uint8_t x : b) os << setw(2) << (int)x;
    return os.str();
}

// Throws on malformed input; callers catch that.
Bytes fromHex(const string &s) {
    Bytes out;
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        out.push_back((uint8_t)stoi(s.substr(i, 2), nullptr, 16));
    return out;
}

Bytes randomBytes(size_t n) {
    random_device rd;
    Bytes b(n);
    for (uint8_t &x : b) x = (uint8_t)(rd() & 0xFF);
    return b;
}

// Compares every byte even after a mismatch, so timing does not reveal
// how many leading bytes were correct.
bool constantTimeEqual(const Bytes &a, const Bytes &b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

string toLower(string s) {
    for (char &c : s) c = (char)tolower((unsigned char)c);
    return s;
}

string trim(const string &s) {
    size_t start = s.find_first_not_of(" \t");
    if (start == string::npos) return "";
    size_t end = s.find_last_not_of(" \t");
    return s.substr(start, end - start + 1);
}

string readLine(const string &prompt) {
    cout << prompt;
    string s;
    if (!getline(cin, s)) {
        cout << "\nInput ended. Exiting.\n";
        exit(0);
    }
    if (!s.empty() && s.back() == '\r') s.pop_back();
    return s;
}

// ============================================================================
// Validation
// ============================================================================
bool isValidUsername(const string &u, string &error) {
    if (u.size() < MIN_USERNAME || u.size() > MAX_USERNAME) {
        error = "username must be " + to_string(MIN_USERNAME) + " to " +
                to_string(MAX_USERNAME) + " characters long.";
        return false;
    }
    for (char c : u) {
        if (!(isalnum((unsigned char)c) || c == '_')) {
            error = "username can only contain letters, digits and underscores.";
            return false;
        }
    }
    return true;
}

bool isValidPassword(const string &p, string &error) {
    if (p.size() < MIN_PASSWORD || p.size() > MAX_PASSWORD) {
        error = "password must be " + to_string(MIN_PASSWORD) + " to " +
                to_string(MAX_PASSWORD) + " characters long.";
        return false;
    }
    bool hasLetter = false, hasDigit = false;
    for (char c : p) {
        if (isalpha((unsigned char)c)) hasLetter = true;
        if (isdigit((unsigned char)c)) hasDigit = true;
    }
    if (!hasLetter || !hasDigit) {
        error = "password must contain at least one letter and one digit.";
        return false;
    }
    return true;
}

// ============================================================================
// Storage: one file per user, e.g. users/alice.txt
// ============================================================================
fs::path userFilePath(const string &username) {
    return fs::path(USER_DIR) / (username + ".txt");
}

// ============================================================================
// Features
// ============================================================================
void registerUser() {
    cout << "\n--- Registration ---\n";

    string username = toLower(trim(readLine("Choose a username: ")));
    string error;
    if (!isValidUsername(username, error)) {
        cout << "Error: " << error << "\n";
        return;
    }
    if (fs::exists(userFilePath(username))) {
        cout << "Error: username '" << username << "' is already taken.\n";
        return;
    }

    string password = readLine("Choose a password: ");
    if (!isValidPassword(password, error)) {
        cout << "Error: " << error << "\n";
        return;
    }
    string confirm = readLine("Confirm password: ");
    if (password != confirm) {
        cout << "Error: passwords do not match.\n";
        return;
    }

    Bytes salt = randomBytes(SALT_BYTES);
    Bytes hash = pbkdf2HmacSha256(password, salt, PBKDF2_ITERATIONS);

    fs::create_directories(USER_DIR);
    ofstream out(userFilePath(username));
    if (!out) {
        cout << "Error: could not save the account. Check folder permissions.\n";
        return;
    }
    out << "username=" << username << "\n";
    out << "iterations=" << PBKDF2_ITERATIONS << "\n";
    out << "salt=" << toHex(salt) << "\n";
    out << "hash=" << toHex(hash) << "\n";

    cout << "Success: account '" << username << "' created. You can now log in.\n";
}

void loginUser() {
    cout << "\n--- Login ---\n";

    string username = toLower(trim(readLine("Username: ")));
    string password = readLine("Password: ");

    // Same message for "no such user" and "wrong password", so an attacker
    // cannot use the login form to find out which usernames exist.
    const string FAIL = "Error: invalid username or password.";

    string error;
    if (!isValidUsername(username, error)) {
        cout << FAIL << "\n";
        return;
    }

    ifstream in(userFilePath(username));
    if (!in) {
        cout << FAIL << "\n";
        return;
    }

    map<string, string> fields;
    string line;
    while (getline(in, line)) {
        size_t eq = line.find('=');
        if (eq != string::npos) fields[line.substr(0, eq)] = line.substr(eq + 1);
    }

    try {
        Bytes salt = fromHex(fields["salt"]);
        Bytes expected = fromHex(fields["hash"]);
        int iterations = stoi(fields["iterations"]);

        Bytes actual = pbkdf2HmacSha256(password, salt, iterations);
        if (constantTimeEqual(actual, expected)) {
            cout << "Success: welcome, " << username << "! You are logged in.\n";
        } else {
            cout << FAIL << "\n";
        }
    } catch (...) {
        cout << "Error: the account file for '" << username << "' is damaged.\n";
    }
}

// ============================================================================
// Main menu
// ============================================================================
int main() {
    cout << "====================================\n";
    cout << "     LOGIN & REGISTRATION SYSTEM    \n";
    cout << "====================================\n";

    while (true) {
        cout << "\n1. Register\n2. Login\n3. Exit\n";
        string choice = readLine("Choose an option: ");

        if (choice == "1") {
            registerUser();
        } else if (choice == "2") {
            loginUser();
        } else if (choice == "3") {
            cout << "Goodbye!\n";
            break;
        } else {
            cout << "Invalid option. Enter 1, 2 or 3.\n";
        }
    }
    return 0;
}
