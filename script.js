document.addEventListener("DOMContentLoaded", function () {
    // =========================================================================
    // DOM References
    // =========================================================================
    const passwordOutput = document.getElementById("password-output");
    const generateBtn = document.getElementById("generate-btn");
    const copyBtn = document.getElementById("copy-btn");
    const entropyBadge = document.getElementById("entropy-badge");
    const entropyValue = document.getElementById("entropy-value");
    const securityNotice = document.getElementById("security-notice");
    const securityNoticeText = document.getElementById("security-notice-text");
    // Note: auto-clear-hint and clear-countdown are dynamically recreated via
    // innerHTML, so we query them fresh each time rather than caching references.

    // Simple mode
    const simpleLengthSlider = document.getElementById("simple-length");
    const simpleLengthValue = document.getElementById("simple-length-value");
    const simpleExcludeAmbiguous = document.getElementById("simple-exclude-ambiguous");

    // Advanced password mode
    const advLengthSlider = document.getElementById("adv-length");
    const advLengthValue = document.getElementById("adv-length-value");

    // Passphrase mode
    const passphraseWordsSlider = document.getElementById("passphrase-words");
    const passphraseWordsValue = document.getElementById("passphrase-words-value");
    const passphraseSeparator = document.getElementById("passphrase-separator");
    const passphraseCapitalize = document.getElementById("passphrase-capitalize");

    // =========================================================================
    // State
    // =========================================================================
    let currentMode = "simple";       // "simple" or "advanced"
    let currentSubMode = "password";  // "password", "hex", "base64", "passphrase"
    let clipboardTimer = null;
    let countdownInterval = null;
    let selectedHexLen = 64;
    let selectedB64Len = 64;

    // =========================================================================
    // Character Sets
    // =========================================================================
    const CHARSETS = {
        uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        lowercase: "abcdefghijklmnopqrstuvwxyz",
        numbers: "0123456789",
        symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?"
    };

    // Ambiguous characters to exclude in Simple mode
    const AMBIGUOUS_CHARS = "lI1O0oB8|`'\"";

    // =========================================================================
    // CSPRNG Utilities
    // =========================================================================

    /**
     * Generate a cryptographically secure random integer in [0, max).
     * Uses rejection sampling to avoid modulo bias.
     */
    function secureRandomInt(max) {
        if (max <= 0) return 0;
        const array = new Uint32Array(1);
        const limit = Math.floor(0xFFFFFFFF / max) * max;
        let value;
        do {
            crypto.getRandomValues(array);
            value = array[0];
        } while (value >= limit);
        return value % max;
    }

    /**
     * Fisher-Yates shuffle using CSPRNG.
     */
    function secureShuffle(arr) {
        const a = arr.slice();
        for (let i = a.length - 1; i > 0; i--) {
            const j = secureRandomInt(i + 1);
            [a[i], a[j]] = [a[j], a[i]];
        }
        return a;
    }

    /**
     * Generate cryptographically random bytes and return as hex string.
     */
    function secureRandomHex(byteCount) {
        const bytes = new Uint8Array(byteCount);
        crypto.getRandomValues(bytes);
        return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    }

    /**
     * Generate cryptographically random bytes and return as Base64 string.
     */
    function secureRandomBase64(byteCount) {
        const bytes = new Uint8Array(byteCount);
        crypto.getRandomValues(bytes);
        let binary = "";
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    // =========================================================================
    // Entropy Calculation
    // =========================================================================

    function calculateEntropy(charsetSize, length) {
        if (charsetSize <= 1 || length <= 0) return 0;
        return Math.floor(length * Math.log2(charsetSize));
    }

    function calculatePassphraseEntropy(wordCount) {
        // EFF wordlist has 7776 words → log2(7776) ≈ 12.925 bits per word
        return Math.floor(wordCount * Math.log2(EFF_WORDLIST.length));
    }

    function getEntropyClass(bits) {
        if (bits < 40) return "entropy-low";
        if (bits < 60) return "entropy-medium";
        if (bits < 100) return "entropy-good";
        return "entropy-excellent";
    }

    function getEntropyLabel(bits) {
        if (bits < 40) return "Weak";
        if (bits < 60) return "Fair";
        if (bits < 100) return "Strong";
        return "Excellent";
    }

    function displayEntropy(bits) {
        const label = getEntropyLabel(bits);
        const cssClass = getEntropyClass(bits);
        entropyBadge.className = "entropy-badge " + cssClass;
        entropyValue.textContent = bits + " bits of entropy \u2014 " + label;
        entropyBadge.style.display = "inline-flex";
    }

    // =========================================================================
    // Password Generation
    // =========================================================================

    function generateSimplePassword() {
        const length = parseInt(simpleLengthSlider.value, 10);
        const excludeAmbiguous = simpleExcludeAmbiguous.checked;

        let charset = CHARSETS.uppercase + CHARSETS.lowercase + CHARSETS.numbers + CHARSETS.symbols;

        if (excludeAmbiguous) {
            charset = charset.split("").filter(c => !AMBIGUOUS_CHARS.includes(c)).join("");
        }

        // Generate password ensuring at least one from each category
        const categories = [CHARSETS.uppercase, CHARSETS.lowercase, CHARSETS.numbers, CHARSETS.symbols]
            .map(cat => {
                if (excludeAmbiguous) {
                    return cat.split("").filter(c => !AMBIGUOUS_CHARS.includes(c)).join("");
                }
                return cat;
            })
            .filter(cat => cat.length > 0);

        let chars = [];

        // One guaranteed character from each category
        for (const cat of categories) {
            chars.push(cat[secureRandomInt(cat.length)]);
        }

        // Fill remaining
        while (chars.length < length) {
            chars.push(charset[secureRandomInt(charset.length)]);
        }

        // Shuffle to avoid predictable positions
        chars = secureShuffle(chars);

        const password = chars.join("");
        const entropy = calculateEntropy(charset.length, length);

        return { output: password, entropy: entropy };
    }

    function generateAdvancedPassword() {
        const length = parseInt(advLengthSlider.value, 10);
        const toggles = document.querySelectorAll(".charset-toggles input[data-charset]");

        let charset = "";
        const activeSets = [];
        toggles.forEach(toggle => {
            if (toggle.checked) {
                const key = toggle.getAttribute("data-charset");
                charset += CHARSETS[key];
                activeSets.push(CHARSETS[key]);
            }
        });

        if (charset.length === 0) {
            return { output: "", entropy: 0, error: "Select at least one character set." };
        }

        let chars = [];

        // Guarantee at least one from each active set
        for (const set of activeSets) {
            chars.push(set[secureRandomInt(set.length)]);
        }

        // Fill remaining
        while (chars.length < length) {
            chars.push(charset[secureRandomInt(charset.length)]);
        }

        chars = secureShuffle(chars);

        const password = chars.join("");
        const entropy = calculateEntropy(charset.length, length);

        return { output: password, entropy: entropy };
    }

    function generateHexKey() {
        // Each hex char = 4 bits; selectedHexLen chars = selectedHexLen/2 bytes
        const byteCount = Math.ceil(selectedHexLen / 2);
        const hex = secureRandomHex(byteCount).slice(0, selectedHexLen);
        const entropy = selectedHexLen * 4; // 4 bits per hex char
        return { output: hex, entropy: entropy };
    }

    function generateBase64Key() {
        // Base64: 4 chars encode 3 bytes; each char ≈ 6 bits
        const byteCount = Math.ceil((selectedB64Len * 3) / 4);
        const b64 = secureRandomBase64(byteCount).slice(0, selectedB64Len);
        // Effective entropy = bytes * 8
        const entropy = Math.floor(byteCount * 8);
        return { output: b64, entropy: entropy };
    }

    function generatePassphrase() {
        const wordCount = parseInt(passphraseWordsSlider.value, 10);
        const separator = passphraseSeparator.value;
        const capitalize = passphraseCapitalize.checked;

        const words = [];
        for (let i = 0; i < wordCount; i++) {
            let word = EFF_WORDLIST[secureRandomInt(EFF_WORDLIST.length)];
            if (capitalize) {
                word = word.charAt(0).toUpperCase() + word.slice(1);
            }
            words.push(word);
        }

        const passphrase = words.join(separator);
        const entropy = calculatePassphraseEntropy(wordCount);

        return { output: passphrase, entropy: entropy };
    }

    // =========================================================================
    // Main Generate Handler
    // =========================================================================

    function handleGenerate() {
        let result;

        if (currentMode === "simple") {
            result = generateSimplePassword();
        } else {
            switch (currentSubMode) {
                case "password":
                    result = generateAdvancedPassword();
                    break;
                case "hex":
                    result = generateHexKey();
                    break;
                case "base64":
                    result = generateBase64Key();
                    break;
                case "passphrase":
                    result = generatePassphrase();
                    break;
                default:
                    result = generateAdvancedPassword();
            }
        }

        if (result.error) {
            passwordOutput.value = "";
            entropyBadge.style.display = "none";
            showSecurityNotice(result.error);
            return;
        }

        // Display output without logging to console
        passwordOutput.value = result.output;

        // Show entropy
        displayEntropy(result.entropy);

        // Show copy button
        copyBtn.style.display = "block";
        copyBtn.classList.remove("copied");
        copyBtn.innerHTML = '<i class="far fa-copy"></i> Copy to Clipboard';

        // Hide auto-clear hint until copy
        const hint = document.getElementById("auto-clear-hint");
        if (hint) hint.style.display = "none";

        // Show relevant security notice
        if (currentMode === "advanced") {
            showSecurityNotice("Generated using window.crypto (CSPRNG). Clipboard auto-clears 30s after copying.");
        } else {
            showSecurityNotice("Generated using window.crypto (CSPRNG). Ambiguous characters " +
                (simpleExcludeAmbiguous.checked ? "excluded" : "included") + ".");
        }

        // Clear any existing clipboard timer
        clearClipboardTimer();
    }

    // =========================================================================
    // Clipboard with Auto-Clear
    // =========================================================================

    function handleCopy() {
        if (!passwordOutput.value) return;

        navigator.clipboard.writeText(passwordOutput.value).then(() => {
            copyBtn.classList.add("copied");
            copyBtn.innerHTML = '<i class="fas fa-check"></i> Copied!';

            // Start 30-second auto-clear countdown
            startClipboardAutoClear();

            setTimeout(() => {
                if (copyBtn.classList.contains("copied")) {
                    copyBtn.classList.remove("copied");
                    copyBtn.innerHTML = '<i class="far fa-copy"></i> Copy to Clipboard ' +
                        '<span class="auto-clear-hint" id="auto-clear-hint">(auto-clears in <span id="clear-countdown">30</span>s)</span>';
                }
            }, 2000);
        }).catch(() => {
            // Fallback for older browsers
            passwordOutput.select();
            document.execCommand("copy");

            copyBtn.classList.add("copied");
            copyBtn.innerHTML = '<i class="fas fa-check"></i> Copied!';
            startClipboardAutoClear();

            setTimeout(() => {
                if (copyBtn.classList.contains("copied")) {
                    copyBtn.classList.remove("copied");
                    copyBtn.innerHTML = '<i class="far fa-copy"></i> Copy to Clipboard ' +
                        '<span class="auto-clear-hint" id="auto-clear-hint">(auto-clears in <span id="clear-countdown">30</span>s)</span>';
                }
            }, 2000);
        });
    }

    function startClipboardAutoClear() {
        clearClipboardTimer();

        let secondsLeft = 30;

        // Update the copy button to show countdown after the "Copied!" message fades
        clipboardTimer = setTimeout(() => {
            // Clear clipboard by writing empty string
            navigator.clipboard.writeText("").catch(() => {
                // Silently fail if clipboard API not available
            });
            showSecurityNotice("Clipboard auto-cleared for security.");
        }, 30000);

        countdownInterval = setInterval(() => {
            secondsLeft--;
            const countdownEl = document.getElementById("clear-countdown");
            if (countdownEl) {
                countdownEl.textContent = secondsLeft;
            }
            if (secondsLeft <= 0) {
                clearInterval(countdownInterval);
                countdownInterval = null;
            }
        }, 1000);
    }

    function clearClipboardTimer() {
        if (clipboardTimer) {
            clearTimeout(clipboardTimer);
            clipboardTimer = null;
        }
        if (countdownInterval) {
            clearInterval(countdownInterval);
            countdownInterval = null;
        }
    }

    // =========================================================================
    // Security Notice
    // =========================================================================

    function showSecurityNotice(message) {
        securityNoticeText.textContent = message;
        securityNotice.style.display = "flex";
    }

    // =========================================================================
    // UI Event Wiring
    // =========================================================================

    // Mode tabs
    document.querySelectorAll(".mode-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".mode-tab").forEach(t => t.classList.remove("active"));
            tab.classList.add("active");

            currentMode = tab.getAttribute("data-mode");

            document.querySelectorAll(".mode-panel").forEach(p => p.classList.remove("active"));
            document.getElementById(currentMode + "-panel").classList.add("active");

            // Reset output
            passwordOutput.value = "";
            entropyBadge.style.display = "none";
            copyBtn.style.display = "none";
            securityNotice.style.display = "none";
            clearClipboardTimer();
        });
    });

    // Advanced sub-tabs
    document.querySelectorAll(".sub-tab").forEach(tab => {
        tab.addEventListener("click", () => {
            document.querySelectorAll(".sub-tab").forEach(t => t.classList.remove("active"));
            tab.classList.add("active");

            currentSubMode = tab.getAttribute("data-submode");

            document.querySelectorAll(".sub-panel").forEach(p => p.classList.remove("active"));
            document.getElementById("sub-" + currentSubMode).classList.add("active");

            // Reset output
            passwordOutput.value = "";
            entropyBadge.style.display = "none";
            copyBtn.style.display = "none";
            securityNotice.style.display = "none";
            clearClipboardTimer();
        });
    });

    // Range sliders
    simpleLengthSlider.addEventListener("input", () => {
        simpleLengthValue.textContent = simpleLengthSlider.value;
    });

    advLengthSlider.addEventListener("input", () => {
        advLengthValue.textContent = advLengthSlider.value;
    });

    passphraseWordsSlider.addEventListener("input", () => {
        passphraseWordsValue.textContent = passphraseWordsSlider.value;
    });

    // Hex preset buttons
    document.querySelectorAll("[data-hexlen]").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll("[data-hexlen]").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            selectedHexLen = parseInt(btn.getAttribute("data-hexlen"), 10);
        });
    });

    // Base64 preset buttons
    document.querySelectorAll("[data-b64len]").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll("[data-b64len]").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            selectedB64Len = parseInt(btn.getAttribute("data-b64len"), 10);
        });
    });

    // Generate and Copy buttons
    generateBtn.addEventListener("click", handleGenerate);
    copyBtn.addEventListener("click", handleCopy);

    // Clean up on page unload
    window.addEventListener("beforeunload", () => {
        clearClipboardTimer();
        // Attempt to clear clipboard on exit
        navigator.clipboard.writeText("").catch(() => {});
    });
});
