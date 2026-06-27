// Cryptographic Vault Main Application Logic

document.addEventListener('DOMContentLoaded', () => {
  // --- UI Elements ---
  const navItems = document.querySelectorAll('.nav-item');
  const tabPanels = document.querySelectorAll('.tab-panel');
  const navTriggers = document.querySelectorAll('.nav-trigger');
  const themeSwitch = document.getElementById('theme-switch');
  
  // --- Tab Navigation System ---
  function switchTab(tabId) {
    // Update active nav button
    navItems.forEach(item => {
      if (item.getAttribute('data-tab') === tabId) {
        item.classList.add('active');
      } else {
        item.classList.remove('active');
      }
    });

    // Update active tab panel
    tabPanels.forEach(panel => {
      if (panel.id === tabId) {
        panel.classList.add('active');
      } else {
        panel.classList.remove('active');
      }
    });
  }

  navItems.forEach(item => {
    item.addEventListener('click', () => {
      switchTab(item.getAttribute('data-tab'));
    });
  });

  navTriggers.forEach(trigger => {
    trigger.addEventListener('click', () => {
      switchTab(trigger.getAttribute('data-tab'));
    });
  });

  // --- Theme Toggle System ---
  themeSwitch.addEventListener('change', () => {
    if (themeSwitch.checked) {
      document.body.className = 'dark-theme';
    } else {
      document.body.className = 'light-theme';
    }
  });

  // --- Copy Clipboard Helper ---
  document.querySelectorAll('.btn-copy').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      const targetElem = document.getElementById(targetId);
      let textToCopy = '';

      if (targetElem.tagName === 'TEXTAREA' || targetElem.tagName === 'INPUT') {
        textToCopy = targetElem.value;
      } else {
        textToCopy = targetElem.textContent;
      }

      navigator.clipboard.writeText(textToCopy).then(() => {
        const originalIcon = btn.innerHTML;
        btn.innerHTML = '<i class="fa-solid fa-check text-emerald"></i>';
        setTimeout(() => {
          btn.innerHTML = originalIcon;
        }, 1500);
      });
    });
  });

  // ==========================================
  // --- ENTROPY & PASSWORD STRENGTH METRICS ---
  // ==========================================
  
  function calculateEntropy(str) {
    if (!str) return 0;
    const len = str.length;
    const freqs = {};
    for (let i = 0; i < len; i++) {
      const char = str[i];
      freqs[char] = (freqs[char] || 0) + 1;
    }
    let entropy = 0;
    for (const char in freqs) {
      const p = freqs[char] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function evaluatePassword(password) {
    if (!password) {
      return { score: 0, text: 'None', color: 'transparent', entropy: 0 };
    }
    
    let score = 0;
    const entropy = (calculateEntropy(password) * password.length).toFixed(1);
    
    if (password.length >= 8) score++;
    if (password.length >= 12) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    
    // Normalize to 0-5 scale
    const finalScore = Math.min(5, Math.floor(score * 0.83));
    
    let text = 'Weak';
    let color = 'var(--accent-danger)';
    
    if (finalScore === 2) {
      text = 'Fair';
      color = 'var(--accent-amber)';
    } else if (finalScore === 3) {
      text = 'Good';
      color = 'var(--accent-cyan)';
    } else if (finalScore === 4) {
      text = 'Strong';
      color = 'var(--accent-emerald)';
    } else if (finalScore === 5) {
      text = 'Excellent';
      color = 'var(--accent-emerald)';
    }
    
    return { score: finalScore, text, color, entropy };
  }

  // Password Input Listener
  const cipherPasswordInput = document.getElementById('cipher-password');
  const togglePwVisibilityBtn = document.getElementById('toggle-pw-visibility');
  const pwStrengthBar = document.getElementById('pw-strength-bar');
  const pwStrengthText = document.getElementById('pw-strength-text');
  const pwEntropyText = document.getElementById('pw-entropy-text');

  cipherPasswordInput.addEventListener('input', () => {
    const metrics = evaluatePassword(cipherPasswordInput.value);
    pwStrengthBar.style.width = `${(metrics.score / 5) * 100}%`;
    pwStrengthBar.style.backgroundColor = metrics.color;
    pwStrengthText.textContent = `Password Strength: ${metrics.text}`;
    pwEntropyText.textContent = `Entropy: ${metrics.entropy} bits`;
  });

  togglePwVisibilityBtn.addEventListener('click', () => {
    const icon = togglePwVisibilityBtn.querySelector('i');
    if (cipherPasswordInput.type === 'password') {
      cipherPasswordInput.type = 'text';
      icon.className = 'fa-regular fa-eye-slash';
    } else {
      cipherPasswordInput.type = 'password';
      icon.className = 'fa-regular fa-eye';
    }
  });


  // ==========================================
  // --- HASH GENERATOR OPERATIONS ---
  // ==========================================
  
  const hashAlgoSelect = document.getElementById('hash-algorithm');
  const enableHmacCheckbox = document.getElementById('enable-hmac');
  const hmacKeyGroup = document.getElementById('hmac-key-group');
  const hmacKeyInput = document.getElementById('hmac-key');
  
  const textHashSubtab = document.getElementById('text-hash-subtab');
  const fileHashSubtab = document.getElementById('file-hash-subtab');
  const textHashContainer = document.getElementById('text-hash-container');
  const fileHashContainer = document.getElementById('file-hash-container');
  
  const hashTextInput = document.getElementById('hash-text-input');
  const hashDropZone = document.getElementById('hash-drop-zone');
  const hashFileSelector = document.getElementById('hash-file-selector');
  const hashFileInfo = document.getElementById('hash-file-info');
  
  const hashOutputHex = document.getElementById('hash-output-hex');
  const hashOutputB64 = document.getElementById('hash-output-b64');
  const hashInputSize = document.getElementById('hash-input-size');
  const hashOutputLength = document.getElementById('hash-output-length');
  const hashInputEntropy = document.getElementById('hash-input-entropy');
  const downloadHashBtn = document.getElementById('download-hash-btn');

  let currentHashMode = 'text'; // 'text' or 'file'
  let currentFileToHash = null;

  // Toggle HMAC
  enableHmacCheckbox.addEventListener('change', () => {
    if (enableHmacCheckbox.checked) {
      hmacKeyGroup.classList.remove('hidden');
    } else {
      hmacKeyGroup.classList.add('hidden');
    }
    triggerHashCalculation();
  });

  hmacKeyInput.addEventListener('input', triggerHashCalculation);
  hashAlgoSelect.addEventListener('change', triggerHashCalculation);

  // Subtabs switching
  textHashSubtab.addEventListener('click', () => {
    textHashSubtab.classList.add('active');
    fileHashSubtab.classList.remove('active');
    textHashContainer.classList.add('active');
    fileHashContainer.classList.remove('active');
    currentHashMode = 'text';
    triggerHashCalculation();
  });

  fileHashSubtab.addEventListener('click', () => {
    fileHashSubtab.classList.add('active');
    textHashSubtab.classList.remove('active');
    fileHashContainer.classList.add('active');
    textHashContainer.classList.remove('active');
    currentHashMode = 'file';
    triggerHashCalculation();
  });

  // Hashing Logic Functions
  function computeTextHash(text, algorithm, hmacEnabled, hmacKey) {
    if (hmacEnabled) {
      switch (algorithm) {
        case 'md5': return CryptoJS.HmacMD5(text, hmacKey);
        case 'sha1': return CryptoJS.HmacSHA1(text, hmacKey);
        case 'sha224': return CryptoJS.HmacSHA224(text, hmacKey);
        case 'sha256': return CryptoJS.HmacSHA256(text, hmacKey);
        case 'sha384': return CryptoJS.HmacSHA384(text, hmacKey);
        case 'sha512': return CryptoJS.HmacSHA512(text, hmacKey);
        case 'sha3-256': return CryptoJS.HmacSHA3(text, hmacKey, { outputLength: 256 });
        case 'sha3-512': return CryptoJS.HmacSHA3(text, hmacKey, { outputLength: 512 });
        default: return CryptoJS.HmacSHA256(text, hmacKey);
      }
    } else {
      switch (algorithm) {
        case 'md5': return CryptoJS.MD5(text);
        case 'sha1': return CryptoJS.SHA1(text);
        case 'sha224': return CryptoJS.SHA224(text);
        case 'sha256': return CryptoJS.SHA256(text);
        case 'sha384': return CryptoJS.SHA384(text);
        case 'sha512': return CryptoJS.SHA512(text);
        case 'sha3-256': return CryptoJS.SHA3(text, { outputLength: 256 });
        case 'sha3-512': return CryptoJS.SHA3(text, { outputLength: 512 });
        default: return CryptoJS.SHA256(text);
      }
    }
  }

  function triggerHashCalculation() {
    if (currentHashMode === 'text') {
      const text = hashTextInput.value;
      const algo = hashAlgoSelect.value;
      const hmacEnabled = enableHmacCheckbox.checked;
      const hmacKey = hmacKeyInput.value;

      const hashObj = computeTextHash(text, algo, hmacEnabled, hmacKey);
      const hex = hashObj.toString(CryptoJS.enc.Hex);
      const b64 = hashObj.toString(CryptoJS.enc.Base64);

      hashOutputHex.textContent = hex;
      hashOutputB64.textContent = b64;
      hashInputSize.textContent = `${text.length} chars`;
      hashOutputLength.textContent = `${hex.length} hex chars (${hex.length * 4} bits)`;
      hashInputEntropy.textContent = `${calculateEntropy(text).toFixed(2)} bits/char`;
    } else if (currentHashMode === 'file' && currentFileToHash) {
      hashFileInfo.textContent = `Computing hash for: ${currentFileToHash.name} (${formatBytes(currentFileToHash.size)})...`;
      
      const reader = new FileReader();
      reader.onload = function(e) {
        const arrayBuffer = e.target.result;
        
        // Convert ArrayBuffer to WordArray for CryptoJS
        const uint8Array = new Uint8Array(arrayBuffer);
        const words = [];
        for (let i = 0; i < uint8Array.length; i += 4) {
          words.push((uint8Array[i] << 24) | (uint8Array[i + 1] << 16) | (uint8Array[i + 2] << 8) | uint8Array[i + 3]);
        }
        const wordArray = CryptoJS.lib.WordArray.create(words, uint8Array.length);
        
        const algo = hashAlgoSelect.value;
        const hmacEnabled = enableHmacCheckbox.checked;
        const hmacKey = hmacKeyInput.value;
        
        const hashObj = computeTextHash(wordArray, algo, hmacEnabled, hmacKey);
        const hex = hashObj.toString(CryptoJS.enc.Hex);
        const b64 = hashObj.toString(CryptoJS.enc.Base64);
        
        hashOutputHex.textContent = hex;
        hashOutputB64.textContent = b64;
        hashInputSize.textContent = formatBytes(currentFileToHash.size);
        hashOutputLength.textContent = `${hex.length} hex chars (${hex.length * 4} bits)`;
        hashInputEntropy.textContent = "File binary entropy N/A";
        hashFileInfo.innerHTML = `<strong>Selected:</strong> ${currentFileToHash.name} (${formatBytes(currentFileToHash.size)})`;
      };
      
      reader.readAsArrayBuffer(currentFileToHash);
    } else {
      // Standby defaults (empty string hashes)
      hashOutputHex.textContent = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
      hashOutputB64.textContent = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
      hashInputSize.textContent = "0 chars";
      hashOutputLength.textContent = "64 hex chars (256 bits)";
      hashInputEntropy.textContent = "0.00 bits/char";
    }
  }

  // Text Hashing Event Listener
  hashTextInput.addEventListener('input', triggerHashCalculation);

  // File drag-drop events
  hashDropZone.addEventListener('click', () => hashFileSelector.click());
  
  hashFileSelector.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
      currentFileToHash = e.target.files[0];
      triggerHashCalculation();
    }
  });

  hashDropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    hashDropZone.classList.add('dragover');
  });

  hashDropZone.addEventListener('dragleave', () => {
    hashDropZone.classList.remove('dragover');
  });

  hashDropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    hashDropZone.classList.remove('dragover');
    if (e.dataTransfer.files.length > 0) {
      currentFileToHash = e.dataTransfer.files[0];
      triggerHashCalculation();
    }
  });

  // Download Hash file
  downloadHashBtn.addEventListener('click', () => {
    const hex = hashOutputHex.textContent;
    const algo = hashAlgoSelect.value.toUpperCase();
    const source = currentHashMode === 'text' ? 'Plaintext String' : `File: ${currentFileToHash ? currentFileToHash.name : 'Unknown'}`;
    const fileContent = `Sentinel Cryptographic Vault - Exported Hash\nAlgorithm: ${algo}\nSource: ${source}\nHash (HEX): ${hex}\nHash (Base64): ${hashOutputB64.textContent}\nTimestamp: ${new Date().toISOString()}\n`;
    
    const blob = new Blob([fileContent], { type: 'text/plain' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `hash-${algo.toLowerCase()}-${Date.now()}.txt`;
    link.click();
  });

  // ==========================================
  // --- HASH DECRYPTER & CRACKER OPERATIONS ---
  // ==========================================

  const crackHashInput = document.getElementById('crack-hash-input');
  const crackAlgoSelect = document.getElementById('crack-algorithm');
  const crackMethodSelect = document.getElementById('crack-method');
  
  const dictOptionsContainer = document.getElementById('dict-options-container');
  const bruteOptionsContainer = document.getElementById('brute-options-container');
  
  const customDictGroup = document.getElementById('custom-dict-group');
  const customDictInput = document.getElementById('custom-dict-input');
  const startCrackBtn = document.getElementById('start-crack-btn');
  const stopCrackBtn = document.getElementById('stop-crack-btn');
  
  const crackerStatusDot = document.getElementById('cracker-status-dot');
  const crackerStatusText = document.getElementById('cracker-status-text');
  const scannerScanLine = document.getElementById('scanner-scan-line');
  const matrixDisplay = document.getElementById('matrix-display');
  
  const crackStatChecked = document.getElementById('crack-stat-checked');
  const crackStatSpeed = document.getElementById('crack-stat-speed');
  const crackStatTime = document.getElementById('crack-stat-time');
  
  const crackResultPanel = document.getElementById('crack-result-panel');
  const crackFailPanel = document.getElementById('crack-fail-panel');
  const recoveredPlaintext = document.getElementById('recovered-plaintext');

  let crackerWorker = null;

  // Method Selection Toggle
  crackMethodSelect.addEventListener('change', () => {
    if (crackMethodSelect.value === 'dictionary') {
      dictOptionsContainer.classList.add('active');
      bruteOptionsContainer.classList.remove('active');
    } else {
      bruteOptionsContainer.classList.add('active');
      dictOptionsContainer.classList.remove('active');
    }
  });

  // Dictionary Source Toggle
  document.querySelectorAll('input[name="dict-source"]').forEach(radio => {
    radio.addEventListener('change', (e) => {
      if (e.target.value === 'custom') {
        customDictGroup.classList.remove('hidden');
      } else {
        customDictGroup.classList.add('hidden');
      }
    });
  });

  // Start Cracker Attack
  startCrackBtn.addEventListener('click', () => {
    const hashVal = crackHashInput.value.trim().toLowerCase();
    
    // Hash formatting check
    if (!hashVal) {
      alert("Please enter a valid target hash to crack.");
      return;
    }
    
    const algo = crackAlgoSelect.value;
    // Basic verification of hash lengths
    const expectedLengths = { md5: 32, sha1: 40, sha256: 64, sha512: 128 };
    if (hashVal.length !== expectedLengths[algo]) {
      if (!confirm(`The entered hash length (${hashVal.length}) does not match the expected length for ${algo.toUpperCase()} (${expectedLengths[algo]} characters). Proceed anyway?`)) {
        return;
      }
    }

    // Reset UI Status
    crackResultPanel.classList.add('hidden');
    crackFailPanel.classList.add('hidden');
    startCrackBtn.classList.add('hidden');
    stopCrackBtn.classList.remove('hidden');
    
    crackerStatusDot.className = 'status-dot pulse-running';
    crackerStatusText.textContent = 'RUNNING CRACK ENGINE...';
    scannerScanLine.classList.remove('hidden');
    
    matrixDisplay.innerHTML = `[INITIALIZING WEB WORKER]\nPreparing cryptographic threads...\nAlgorithm: ${algo.toUpperCase()}\nTarget: ${hashVal}\n`;
    
    // Parse custom dictionary if selected
    let customDictionary = [];
    const dictSource = document.querySelector('input[name="dict-source"]:checked').value;
    if (dictSource === 'custom') {
      customDictionary = customDictInput.value.split('\n')
        .map(w => w.trim())
        .filter(w => w.length > 0);
      if (customDictionary.length === 0) {
        alert("Custom wordlist is empty. Preloaded dictionary will be used instead.");
      }
    }

    // Determine charset for brute force
    let charset = '';
    if (document.getElementById('charset-nums').checked) charset += '0123456789';
    if (document.getElementById('charset-lower').checked) charset += 'abcdefghijklmnopqrstuvwxyz';
    if (document.getElementById('charset-upper').checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (document.getElementById('charset-special').checked) charset += '!@#$%^&*()_+-=[]{}|;:,./<>?';
    
    if (crackMethodSelect.value === 'bruteforce' && charset.length === 0) {
      alert("Please select at least one character set for brute force.");
      stopCracking();
      return;
    }

    const maxLength = document.getElementById('brute-max-len').value;

    // Inlined worker code to allow running directly from file:// URLs without CORS blocks
    const workerCode = `
      importScripts('https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.1.1/crypto-js.min.js');

      const defaultDictionary = [
        "123456", "password", "123456789", "12345678", "12345", "qwerty", "1234567", "google", "drowssap",
        "letmein1", "picture1", "password123", "1234567890", "111111", "123123", "admin", "login", "root",
        "welcome", "shadow", "monkey", "charlie", "dragon", "football", "soccer", "baseball", "hockey",
        "mustang", "princess", "iloveyou", "pretty", "beautiful", "angel", "freedom", "cookie", "cupcake",
        "superman", "batman", "spiderman", "starwars", "avengers", "matrix", "secret", "hidden", "private",
        "security", "hacker", "crypto", "bitcoin", "ethereum", "blockchain", "solana", "cardano", "ripple",
        "hunter2", "yellow", "orange", "purple", "ginger", "pepper", "garlic", "wizard", "magic", "unicorn",
        "phoenix", "galaxy", "universe", "cosmos", "nature", "forest", "mountain", "ocean", "river", "desert",
        "summer", "winter", "spring", "autumn", "october", "december", "january", "august", "friday", "sunday",
        "coffee", "whiskey", "tequila", "cheers", "guitar", "piano", "drums", "music", "artist", "legend",
        "perfect", "awesome", "excellent", "brilliant", "fantastic", "genius", "success", "winner", "champion"
      ];

      self.onmessage = function(e) {
        const { type, hashToCrack, algorithm, method, charset, maxLength, customDictionary } = e.data;

        if (type === 'start') {
          const startTime = Date.now();
          const targetHash = hashToCrack.trim().toLowerCase();

          if (method === 'dictionary') {
            const wordList = (customDictionary && customDictionary.length > 0) ? customDictionary : defaultDictionary;
            runDictionaryAttack(targetHash, algorithm, wordList, startTime);
          } else if (method === 'bruteforce') {
            runBruteForceAttack(targetHash, algorithm, charset, parseInt(maxLength, 10), startTime);
          }
        }
      };

      function runDictionaryAttack(targetHash, algorithm, dictionary, startTime) {
        let totalChecked = 0;
        let lastReport = Date.now();

        for (let i = 0; i < dictionary.length; i++) {
          const candidate = dictionary[i];
          const hash = computeHash(candidate, algorithm);
          totalChecked++;

          if (hash === targetHash) {
            postMessage({
              type: 'success',
              candidate: candidate,
              checked: totalChecked,
              elapsed: Date.now() - startTime
            });
            return;
          }

          const now = Date.now();
          if (now - lastReport > 100 || totalChecked % 10000 === 0) {
            postMessage({
              type: 'progress',
              checked: totalChecked,
              current: candidate,
              elapsed: now - startTime
            });
            lastReport = now;
          }
        }

        postMessage({
          type: 'failure',
          checked: totalChecked,
          elapsed: Date.now() - startTime
        });
      }

      function runBruteForceAttack(targetHash, algorithm, charset, maxLength, startTime) {
        const charsetLen = charset.length;
        let totalChecked = 0;
        let lastReport = Date.now();

        for (let len = 1; len <= maxLength; len++) {
          const indices = new Array(len).fill(0);
          let finished = false;

          while (!finished) {
            let candidate = '';
            for (let i = 0; i < len; i++) {
              candidate += charset[indices[i]];
            }

            const hash = computeHash(candidate, algorithm);
            totalChecked++;

            if (hash === targetHash) {
              postMessage({
                type: 'success',
                candidate: candidate,
                checked: totalChecked,
                elapsed: Date.now() - startTime
              });
              return;
            }

            const now = Date.now();
            if (now - lastReport > 100 || totalChecked % 50000 === 0) {
              postMessage({
                type: 'progress',
                checked: totalChecked,
                current: candidate,
                elapsed: now - startTime
            });
              lastReport = now;
            }

            let idx = len - 1;
            while (idx >= 0) {
              indices[idx]++;
              if (indices[idx] < charsetLen) {
                break;
              }
              indices[idx] = 0;
              idx--;
            }
            if (idx < 0) {
              finished = true;
            }
          }
        }

        postMessage({
          type: 'failure',
          checked: totalChecked,
          elapsed: Date.now() - startTime
        });
      }

      function computeHash(text, algorithm) {
        switch (algorithm) {
          case 'md5': return CryptoJS.MD5(text).toString();
          case 'sha1': return CryptoJS.SHA1(text).toString();
          case 'sha256': return CryptoJS.SHA256(text).toString();
          case 'sha512': return CryptoJS.SHA512(text).toString();
          default: return CryptoJS.SHA256(text).toString();
        }
      }
    `;

    // Launch Background Thread Worker using Blob URL
    const blob = new Blob([workerCode], { type: 'application/javascript' });
    crackerWorker = new Worker(URL.createObjectURL(blob));
    
    crackerWorker.postMessage({
      type: 'start',
      hashToCrack: hashVal,
      algorithm: algo,
      method: crackMethodSelect.value,
      charset,
      maxLength,
      customDictionary
    });

    crackerWorker.onmessage = function(e) {
      const data = e.data;
      if (data.type === 'progress') {
        const sec = (data.elapsed / 1000).toFixed(1);
        const rate = Math.floor(data.checked / (data.elapsed / 1000 || 0.001));
        
        crackStatChecked.textContent = data.checked.toLocaleString();
        crackStatSpeed.textContent = `${rate.toLocaleString()} H/s`;
        crackStatTime.textContent = `${sec}s`;
        
        matrixDisplay.innerHTML = `[SCANNING SPACE]\n` +
          `Checked: ${data.checked.toLocaleString()}\n` +
          `Speed: ${rate.toLocaleString()} hashes/sec\n` +
          `Current Guess: "${data.current}"\n` +
          `Time elapsed: ${sec} seconds\n`;
      } 
      else if (data.type === 'success') {
        // Success
        stopCracking('success');
        const sec = (data.elapsed / 1000).toFixed(2);
        const rate = Math.floor(data.checked / (data.elapsed / 1000 || 0.001));
        
        crackStatChecked.textContent = data.checked.toLocaleString();
        crackStatSpeed.textContent = `${rate.toLocaleString()} H/s`;
        crackStatTime.textContent = `${sec}s`;
        
        recoveredPlaintext.textContent = data.candidate;
        crackResultPanel.classList.remove('hidden');
        
        matrixDisplay.innerHTML = `[CRACK SUCCESSFUL!]\n` +
          `Original message recovered: "${data.candidate}"\n` +
          `Total hashes evaluated: ${data.checked.toLocaleString()}\n` +
          `Computation time: ${sec}s`;
      } 
      else if (data.type === 'failure') {
        // Space exhausted
        stopCracking('failure');
        const sec = (data.elapsed / 1000).toFixed(1);
        crackStatChecked.textContent = data.checked.toLocaleString();
        crackStatSpeed.textContent = '0 H/s';
        crackStatTime.textContent = `${sec}s`;
        
        crackFailPanel.classList.remove('hidden');
        
        matrixDisplay.innerHTML = `[CRACK FAILED]\n` +
          `Searched all available combinations.\n` +
          `Total checked: ${data.checked.toLocaleString()}\n` +
          `No match found in current dataset.`;
      }
    };
  });

  stopCrackBtn.addEventListener('click', () => {
    stopCracking('standby');
    matrixDisplay.innerHTML = `[ABORTED]\nAttack stopped by user requested signal.`;
  });

  function stopCracking(resultState = 'standby') {
    if (crackerWorker) {
      crackerWorker.terminate();
      crackerWorker = null;
    }
    
    startCrackBtn.classList.remove('hidden');
    stopCrackBtn.classList.add('hidden');
    scannerScanLine.classList.add('hidden');

    if (resultState === 'success') {
      crackerStatusDot.className = 'status-dot pulse-success';
      crackerStatusText.textContent = 'DECRYPTION COMPLETE';
    } else if (resultState === 'failure') {
      crackerStatusDot.className = 'status-dot pulse-fail';
      crackerStatusText.textContent = 'EXHAUSTED / FAILED';
    } else {
      crackerStatusDot.className = 'status-dot pulse-idle';
      crackerStatusText.textContent = 'SYSTEM STANDBY';
    }
  }


  // ==========================================
  // --- SYMMETRIC CIPHER OPERATIONS ---
  // ==========================================

  const cipherAlgoSelect = document.getElementById('cipher-algorithm');
  
  const modeEncryptBtn = document.getElementById('cipher-mode-encrypt');
  const modeDecryptBtn = document.getElementById('cipher-mode-decrypt');
  
  const textCipherSubtab = document.getElementById('text-cipher-subtab');
  const fileCipherSubtab = document.getElementById('file-cipher-subtab');
  const textCipherContainer = document.getElementById('text-cipher-container');
  const fileCipherContainer = document.getElementById('file-cipher-container');
  
  const cipherInputLabel = document.getElementById('cipher-input-label');
  const cipherTextInput = document.getElementById('cipher-text-input');
  
  const cipherDropZone = document.getElementById('cipher-drop-zone');
  const cipherFileSelector = document.getElementById('cipher-file-selector');
  const cipherFileInfo = document.getElementById('cipher-file-info');
  const fileCipherInstruction = document.getElementById('file-cipher-instruction');
  
  const runCipherBtn = document.getElementById('run-cipher-btn');
  
  const cipherOutputTitle = document.getElementById('cipher-output-title');
  const cipherOutputFormatLbl = document.getElementById('cipher-output-format-lbl');
  
  const textCipherOutputContainer = document.getElementById('text-cipher-output-container');
  const cipherOutputBox = document.getElementById('cipher-output-box');
  
  const fileCipherOutputContainer = document.getElementById('file-cipher-output-container');
  const fileStatusHeader = document.getElementById('file-status-header');
  const fileStatusDesc = document.getElementById('file-status-desc');
  const downloadCipherFileBtn = document.getElementById('download-cipher-file-btn');

  let currentCipherMode = 'encrypt'; // 'encrypt' or 'decrypt'
  let currentCipherContent = 'text'; // 'text' or 'file'
  let currentFileToCipher = null;
  let processedFileBlob = null;
  let processedFileName = '';

  // Mode Selection Buttons (Encrypt / Decrypt)
  modeEncryptBtn.addEventListener('click', () => {
    currentCipherMode = 'encrypt';
    modeEncryptBtn.classList.add('active');
    modeDecryptBtn.classList.remove('active');
    runCipherBtn.innerHTML = '<i class="fa-solid fa-lock"></i> Encrypt Content';
    cipherOutputTitle.textContent = 'Encrypted Ciphertext Output';
    cipherOutputFormatLbl.textContent = 'BASE64 ENCODED CIPHERTEXT';
    
    if (currentCipherContent === 'text') {
      cipherInputLabel.textContent = 'Plaintext to Encrypt';
      cipherTextInput.placeholder = 'Enter your confidential message here...';
    } else {
      fileCipherInstruction.textContent = 'Drag & Drop file to encrypt or click';
    }
  });

  modeDecryptBtn.addEventListener('click', () => {
    currentCipherMode = 'decrypt';
    modeDecryptBtn.classList.add('active');
    modeEncryptBtn.classList.remove('active');
    runCipherBtn.innerHTML = '<i class="fa-solid fa-unlock"></i> Decrypt Content';
    cipherOutputTitle.textContent = 'Decrypted Plaintext Output';
    cipherOutputFormatLbl.textContent = 'RECOVERED UTF-8 TEXT';
    
    if (currentCipherContent === 'text') {
      cipherInputLabel.textContent = 'Ciphertext to Decrypt (Base64)';
      cipherTextInput.placeholder = 'Paste Base64 encrypted cipher string here...';
    } else {
      fileCipherInstruction.textContent = 'Drag & Drop .enc file to decrypt or click';
    }
  });

  // Content Selection Subtabs (Text / File)
  textCipherSubtab.addEventListener('click', () => {
    textCipherSubtab.classList.add('active');
    fileCipherSubtab.classList.remove('active');
    textCipherContainer.classList.add('active');
    fileCipherContainer.classList.remove('active');
    currentCipherContent = 'text';
    
    textCipherOutputContainer.classList.remove('hidden');
    fileCipherOutputContainer.classList.add('hidden');
  });

  fileCipherSubtab.addEventListener('click', () => {
    fileCipherSubtab.classList.add('active');
    textCipherSubtab.classList.remove('active');
    fileCipherContainer.classList.add('active');
    textCipherContainer.classList.remove('active');
    currentCipherContent = 'file';
    
    // Switch outputs
    if (processedFileBlob) {
      fileCipherOutputContainer.classList.remove('hidden');
      textCipherOutputContainer.classList.add('hidden');
    } else {
      textCipherOutputContainer.classList.remove('hidden');
      fileCipherOutputContainer.classList.add('hidden');
    }
  });

  // File inputs selectors for Symmetric ciphers
  cipherDropZone.addEventListener('click', () => cipherFileSelector.click());
  
  cipherFileSelector.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
      currentFileToCipher = e.target.files[0];
      cipherFileInfo.innerHTML = `<strong>Selected:</strong> ${currentFileToCipher.name} (${formatBytes(currentFileToCipher.size)})`;
    }
  });

  cipherDropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    cipherDropZone.classList.add('dragover');
  });

  cipherDropZone.addEventListener('dragleave', () => {
    cipherDropZone.classList.remove('dragover');
  });

  cipherDropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    cipherDropZone.classList.remove('dragover');
    if (e.dataTransfer.files.length > 0) {
      currentFileToCipher = e.dataTransfer.files[0];
      cipherFileInfo.innerHTML = `<strong>Selected:</strong> ${currentFileToCipher.name} (${formatBytes(currentFileToCipher.size)})`;
    }
  });

  // Run Encryption/Decryption Algorithm
  runCipherBtn.addEventListener('click', () => {
    const password = cipherPasswordInput.value;
    const algo = cipherAlgoSelect.value;
    
    if (!password) {
      alert("A password passphrase is required for encryption and decryption.");
      return;
    }

    if (currentCipherContent === 'text') {
      const textVal = cipherTextInput.value.trim();
      if (!textVal) {
        alert("Please enter text content to process.");
        return;
      }

      try {
        if (currentCipherMode === 'encrypt') {
          let encrypted = '';
          if (algo === 'aes') {
            encrypted = CryptoJS.AES.encrypt(textVal, password).toString();
          } else if (algo === 'tripledes') {
            encrypted = CryptoJS.TripleDES.encrypt(textVal, password).toString();
          } else if (algo === 'rabbit') {
            encrypted = CryptoJS.Rabbit.encrypt(textVal, password).toString();
          }
          cipherOutputBox.value = encrypted;
        } else {
          // Decrypt
          let decryptedBytes;
          if (algo === 'aes') {
            decryptedBytes = CryptoJS.AES.decrypt(textVal, password);
          } else if (algo === 'tripledes') {
            decryptedBytes = CryptoJS.TripleDES.decrypt(textVal, password);
          } else if (algo === 'rabbit') {
            decryptedBytes = CryptoJS.Rabbit.decrypt(textVal, password);
          }
          
          const decryptedText = decryptedBytes.toString(CryptoJS.enc.Utf8);
          if (!decryptedText) {
            throw new Error("Wrong passphrase or corrupt data");
          }
          cipherOutputBox.value = decryptedText;
        }
      } catch (err) {
        alert("Decryption failed. Please verify your passcode is correct and that the ciphertext was generated with this tool and algorithm.");
        cipherOutputBox.value = "";
      }
    } else {
      // Binary File Mode
      if (!currentFileToCipher) {
        alert("Please upload a file to process.");
        return;
      }

      const reader = new FileReader();

      if (currentCipherMode === 'encrypt') {
        // Read file as Data URL (Base64 wrapper with MimeType details)
        cipherFileInfo.textContent = `Encrypting file: ${currentFileToCipher.name}...`;
        reader.onload = function(e) {
          try {
            const dataUrl = e.target.result;
            let encrypted = '';
            
            if (algo === 'aes') {
              encrypted = CryptoJS.AES.encrypt(dataUrl, password).toString();
            } else if (algo === 'tripledes') {
              encrypted = CryptoJS.TripleDES.encrypt(dataUrl, password).toString();
            } else if (algo === 'rabbit') {
              encrypted = CryptoJS.Rabbit.encrypt(dataUrl, password).toString();
            }

            processedFileBlob = new Blob([encrypted], { type: 'text/plain' });
            processedFileName = `${currentFileToCipher.name}.enc`;

            fileStatusHeader.textContent = 'File Encrypted Successfully!';
            fileStatusDesc.textContent = `Encrypted filename: ${processedFileName}. Download the local payload below.`;
            
            // Toggle Display
            textCipherOutputContainer.classList.add('hidden');
            fileCipherOutputContainer.classList.remove('hidden');
            cipherFileInfo.innerHTML = `<strong>Encrypted:</strong> ${currentFileToCipher.name}`;
          } catch (err) {
            alert("File encryption failed: " + err.message);
          }
        };
        reader.readAsDataURL(currentFileToCipher);
      } else {
        // Decrypt
        if (!currentFileToCipher.name.toLowerCase().endsWith('.enc')) {
          if (!confirm("The selected file does not have a '.enc' extension. Are you sure you want to attempt decryption on it?")) {
            return;
          }
        }

        cipherFileInfo.textContent = `Decrypting file: ${currentFileToCipher.name}...`;
        reader.onload = function(e) {
          try {
            const ciphertext = e.target.result;
            let decryptedBytes;
            
            if (algo === 'aes') {
              decryptedBytes = CryptoJS.AES.decrypt(ciphertext, password);
            } else if (algo === 'tripledes') {
              decryptedBytes = CryptoJS.TripleDES.decrypt(ciphertext, password);
            } else if (algo === 'rabbit') {
              decryptedBytes = CryptoJS.Rabbit.decrypt(ciphertext, password);
            }

            const decryptedDataUrl = decryptedBytes.toString(CryptoJS.enc.Utf8);
            
            if (!decryptedDataUrl || !decryptedDataUrl.startsWith('data:')) {
              throw new Error("Wrong passphrase or corrupt cipher block");
            }

            // Convert decrypted DataURL back to Binary Blob
            const splitData = decryptedDataUrl.split(',');
            const mimeType = splitData[0].match(/:(.*?);/)[1];
            const byteString = atob(splitData[1]);
            const arrayBuffer = new ArrayBuffer(byteString.length);
            const uint8Array = new Uint8Array(arrayBuffer);
            
            for (let i = 0; i < byteString.length; i++) {
              uint8Array[i] = byteString.charCodeAt(i);
            }

            processedFileBlob = new Blob([arrayBuffer], { type: mimeType });
            processedFileName = currentFileToCipher.name.replace(/\.enc$/i, '');

            fileStatusHeader.textContent = 'File Decrypted Successfully!';
            fileStatusDesc.textContent = `Decrypted file: ${processedFileName}. Ready for system download.`;
            
            // Toggle Display
            textCipherOutputContainer.classList.add('hidden');
            fileCipherOutputContainer.classList.remove('hidden');
            cipherFileInfo.innerHTML = `<strong>Decrypted:</strong> ${processedFileName}`;
          } catch (err) {
            alert("Decryption failed. Please verify your passcode is correct and that the file was encrypted with the selected algorithm.");
            cipherFileInfo.innerHTML = `<span class="text-danger">Decryption Error: Bad passcode or corrupt file.</span>`;
          }
        };
        reader.readAsText(currentFileToCipher);
      }
    }
  });

  // Download encrypted/decrypted file
  downloadCipherFileBtn.addEventListener('click', () => {
    if (processedFileBlob && processedFileName) {
      const link = document.createElement('a');
      link.href = URL.createObjectURL(processedFileBlob);
      link.download = processedFileName;
      link.click();
    }
  });

  // Helper function to format sizes
  function formatBytes(bytes, decimals = 2) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const dm = decimals < 0 ? 0 : decimals;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(dm)) + ' ' + sizes[i];
  }
  
});
