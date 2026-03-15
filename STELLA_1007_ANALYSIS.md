# STELLA 1007 — Hidden Elements Analysis

## Image Overview

A Cicada 3301-style puzzle image from **Hackademia** containing multiple layers of hidden information.

## Visible Elements

| Element | Value | Meaning |
|---------|-------|---------|
| Title | **STELLA 1007** | "Stella" = Latin for "star"; 1007 = 19 × 53 (product of two primes) |
| Illustration | Cicada/moth with spread wings | References Cicada 3301 cryptographic puzzle series |
| Latin phrase | **LUMEN CLAVIS COGNITIONIS EST** | "Light is the key of knowledge" |
| Source | **HACKADEMIA** | Challenge organizer |
| Background | Columns of binary (1s and 0s) | Encodes hidden message(s) |

## Hidden Elements Found

### 1. Binary Background Message
The binary digits in the background, when read and decoded as 8-bit ASCII, spell:
> **"hidden in plain sight"**

### 2. Latin Cryptographic Clues
- **"LUMEN CLAVIS COGNITIONIS EST"** = "Light is the key of knowledge"
- This strongly implies **luminance-based steganography** — the light/brightness channel of the image likely contains additional hidden data
- The word **"LUMEN"** or **"light"** may serve as a password for steganographic extraction (e.g., `steghide` passphrase)

### 3. Numerical Significance — 1007
- `1007 = 19 × 53` — both **prime factors**
- In Cicada 3301 tradition, prime numbers serve as keys for ciphers and positional decoding
- Could indicate positions in a book cipher or grid coordinates

### 4. Gematria Values (A=1, B=2, ... Z=26)
| Word | Value |
|------|-------|
| STELLA | 69 |
| LUMEN | 65 |
| CLAVIS | 66 |
| COGNITIONIS | 134 |
| EST | 44 |
| Full Latin phrase | 309 |

### 5. Potential Steganographic Layers
Without the raw image file, the following techniques are suspected but cannot be confirmed:
- **LSB (Least Significant Bit)** encoding in pixel data
- **EXIF metadata** containing hidden clues
- **Embedded files** extractable via `binwalk` or `steghide`
- **Color channel separation** — individual R/G/B or luminance channels may reveal hidden text or images

## Summary

The primary hidden message is **"hidden in plain sight"**, encoded in the binary background. The Latin phrase serves as both a thematic clue and a likely steganographic password pointing to luminance-based data extraction. The number 1007 (19 × 53) provides prime-based keys consistent with Cicada 3301 cryptographic traditions.
