# Secure Password Generator

A lightweight, single-file Python script that generates strong random passwords with Python's built-in \`secrets\` module (cryptographically secure randomness).

Created by Joe Shenouda ([www.shenouda.nl](https://www.shenouda.nl))

## Features

- Customizable password length
- Optional uppercase letters, digits and special characters
- Uses \`secrets.choice\` instead of the \`random\` module, so passwords are suitable for real use
- No dependencies beyond the Python standard library

## Requirements

- Python 3.6 or newer

## Usage

1. Download \`secure_password_generator.py\`.
2. Open a terminal in the folder that contains the script.
3. Run it:

   \`\`\`bash
   python secure_password_generator.py
   \`\`\`

   Example output:

   \`\`\`text
   Generated secure password: g7#Kp2!vQx9@Lm4T
   \`\`\`

## Customization

Edit the values at the bottom of \`secure_password_generator.py\`:

| Variable | Meaning | Default |
|---|---|---|
| \`password_length\` | Length of the generated password | \`16\` |
| \`include_uppercase\` | Include uppercase letters | \`True\` |
| \`include_numbers\` | Include digits | \`True\` |
| \`include_special_chars\` | Include punctuation | \`True\` |

Or import the function in your own code:

\`\`\`python
from secure_password_generator import generate_secure_password

print(generate_secure_password(24))
\`\`\`

## License

MIT. See the [LICENSE](LICENSE) file.

## Support

If you would like to support this project, you can make a donation through PayPal:

[![Donate with PayPal](https://img.shields.io/badge/Donate-PayPal-blue)](https://www.paypal.com/donate/?business=P9L4Y9YQYEW3Y&no_recurring=0&currency_code=EUR)

Don't forget to give this repo a star!
