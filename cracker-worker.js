// Web Worker for Cryptographic Hash Cracking
importScripts('https://cdnjs.cloudflare.com/ajax/libs/crypto-js/4.1.1/crypto-js.min.js');

// Preloaded common passwords dictionary (Top 100)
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
      // Build candidate string from indices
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

      // Increment indices (base-N addition)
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
    case 'md5':
      return CryptoJS.MD5(text).toString();
    case 'sha1':
      return CryptoJS.SHA1(text).toString();
    case 'sha256':
      return CryptoJS.SHA256(text).toString();
    case 'sha512':
      return CryptoJS.SHA512(text).toString();
    default:
      return CryptoJS.SHA256(text).toString();
  }
}
