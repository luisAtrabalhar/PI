#include <helib/helib.h>
#include <fstream>
#include <sstream>
#include <iostream>
#include <vector>
#include <chrono>
#include <string>
#include <algorithm>

// Base64 Encoding Helper
static const std::string base64_chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

std::string base64_encode(const std::string& in) {
    std::string out;
    int val = 0, valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(base64_chars[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(base64_chars[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

int main() {
    // Specify which columns to encrypt (0-based indices)
    std::vector<int> columns_to_encrypt = {2, 3, 4}; // Example: encrypt columns 0, 2, and 4

    // Initialize context and keys
    helib::Context context = helib::ContextBuilder<helib::BGV>().m(4096).p(499).r(1).bits(200).c(2).build();
    helib::SecKey secret_key(context);
    secret_key.GenSecKey();
    const helib::PubKey& public_key = secret_key;
    const helib::EncryptedArray& ea = context.getEA();

    std::ifstream input("datasets/balanced_output_small_x_real_data.csv");
    if (!input.is_open()) {
        std::cerr << "Could not open input file.\n";
        return 1;
    }

    std::vector<std::string> output_lines;
    auto start_time = std::chrono::high_resolution_clock::now();

    std::string line;
    while (std::getline(input, line)) {
        std::stringstream ss(line);
        std::string cell;
        std::vector<std::string> encrypted_row;
        int col_idx = 0;

        while (std::getline(ss, cell, ',')) {
            bool encrypt_this = std::find(columns_to_encrypt.begin(), columns_to_encrypt.end(), col_idx) != columns_to_encrypt.end();
            if (encrypt_this) {
                bool encrypted = false;
                try {
                    long value = std::stol(cell);  // Try parsing as number
                    std::vector<long> vec(ea.size(), value);
                    helib::Ptxt<helib::BGV> ptxt(context, vec);
                    helib::Ctxt ctxt(public_key);
                    public_key.Encrypt(ctxt, ptxt);

                    std::ostringstream oss;
                    ctxt.writeTo(oss);
                    std::string serialized = oss.str();
                    std::string b64 = base64_encode(serialized);
                    encrypted_row.push_back("\"" + b64 + "\"");
                    encrypted = true;
                } catch (...) {
                    // Not an integer — try IP
                    try {
                        std::stringstream ss(cell);
                        int a, b, c, d;
                        char dot1, dot2, dot3;
                        if ((ss >> a >> dot1 >> b >> dot2 >> c >> dot3 >> d) &&
                            dot1 == '.' && dot2 == '.' && dot3 == '.') {
                            unsigned long ip_int = (a << 24) | (b << 16) | (c << 8) | d;
                            std::vector<long> vec(ea.size(), ip_int);
                            helib::Ptxt<helib::BGV> ptxt(context, vec);
                            helib::Ctxt ctxt(public_key);
                            public_key.Encrypt(ctxt, ptxt);

                            std::ostringstream oss;
                            ctxt.writeTo(oss);
                            std::string serialized = oss.str();
                            std::string b64 = base64_encode(serialized);
                            encrypted_row.push_back("\"" + b64 + "\"");
                            encrypted = true;
                        }
                    } catch (...) {
                    }
                }
                if (!encrypted) {
                    encrypted_row.push_back("\"" + cell + "\"");
                }
            } else {
                encrypted_row.push_back("\"" + cell + "\"");
            }
            col_idx++;
        }

        // Join encrypted row into a CSV line
        std::ostringstream line_stream;
        for (size_t i = 0; i < encrypted_row.size(); ++i) {
            line_stream << encrypted_row[i];
            if (i < encrypted_row.size() - 1)
                line_stream << ",";
        }

        output_lines.push_back(line_stream.str());
    }

    auto end_time = std::chrono::high_resolution_clock::now();
    std::chrono::duration<double, std::ratio<60>> duration_minutes = end_time - start_time;
    input.close();

    // Write to output file
    std::ofstream output("datasets_encriptados/balanced_output_small_x_real_data_some_encrypted_bgv.csv");
    if (!output.is_open()) {
        std::cerr << "Could not open output file.\n";
        return 1;
    }

    output << "Encryption time (minutes): " << duration_minutes.count() << "\n";
    for (const std::string& line : output_lines) {
        output << line << "\n";
    }

    output.close();

    // Output sample encrypted row to console
    if (!output_lines.empty()) {
        std::cout << "Sample Encrypted Row:\n" << output_lines[1] << "\n";
    }

    std::cout << "Encryption completed in " << duration_minutes.count() << " minutes.\n";

    return 0;
}