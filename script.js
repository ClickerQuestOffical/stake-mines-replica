'use strict';

/*
 * MINES LAB — local educational demonstration
 *
 * Board-generation algorithm (also used by Verify):
 * 1. The server seed is 32 cryptographically random bytes, represented as hex.
 * 2. Its commitment is SHA-256(serverSeedBytes), also represented as hex.
 * 3. For each round, HMAC-SHA-256 uses the server seed bytes as the key and
 *    `mines-lab-v1|<clientSeed>|<nonce>|<blockCounter>` as the UTF-8 message.
 * 4. The resulting digest is read as big-endian unsigned 32-bit integers.
 *    Rejection sampling removes modulo bias before each draw.
 * 5. A partial Fisher-Yates shuffle selects unique mine positions from 0..24.
 *
 * This is intentionally local and inspectable. It is not an operator-backed
 * fairness service: the person running this page can inspect the server seed.
 */

(() => {
  const BOARD_SIZE = 25;
  const GRID_SIDE = 5;
  const MAX_MINES = 24;
  const SEED_BYTES = 32;
  const ALGORITHM_PREFIX = 'mines-lab-v1';

  const elements = {
    board: document.getElementById('game-board'),
    newRound: document.getElementById('new-round'),
    mineCount: document.getElementById('mine-count'),
    mineCountNote: document.getElementById('mine-count-note'),
    safeCount: document.getElementById('safe-count'),
    boardStatus: document.querySelector('.board-status'),
    boardStatusIndicator: document.getElementById('board-status-indicator'),
    boardStatusText: document.getElementById('board-status-text'),
    sideStatusText: document.getElementById('side-status-text'),
    fairnessOpen: document.getElementById('fairness-open'),
    fairnessModal: document.getElementById('fairness-modal'),
    infoOpen: document.getElementById('info-open'),
    infoModal: document.getElementById('info-modal'),
    motionToggle: document.getElementById('motion-toggle'),
    activeClientSeed: document.getElementById('active-client-seed'),
    activeServerHash: document.getElementById('active-server-hash'),
    roundsWithPair: document.getElementById('rounds-with-pair'),
    newClientSeed: document.getElementById('new-client-seed'),
    changeSeed: document.getElementById('change-seed'),
    seedFeedback: document.getElementById('seed-feedback'),
    savedPairSelect: document.getElementById('saved-pair-select'),
    loadPair: document.getElementById('load-pair'),
    verifyServerSeed: document.getElementById('verify-server-seed'),
    verifyServerHash: document.getElementById('verify-server-hash'),
    verifyClientSeed: document.getElementById('verify-client-seed'),
    verifyNonce: document.getElementById('verify-nonce'),
    verifyMineCount: document.getElementById('verify-mine-count'),
    verifyButton: document.getElementById('verify-button'),
    verifyResult: document.getElementById('verify-result'),
    verifyResultIcon: document.getElementById('verify-result-icon'),
    verifyResultTitle: document.getElementById('verify-result-title'),
    verifyResultMessage: document.getElementById('verify-result-message'),
    minePositionWrap: document.getElementById('mine-position-wrap'),
    minePositionList: document.getElementById('mine-position-list'),
    toast: document.getElementById('toast')
  };

  const state = {
    currentPair: null,
    roundsMade: 0,
    currentRound: null,
    archivedPairs: [],
    previousFocus: null,
    toastTimer: null
  };

  function assertCryptoSupport() {
    if (!globalThis.crypto || !crypto.getRandomValues || !crypto.subtle || !crypto.subtle.importKey || !crypto.subtle.sign) {
      throw new Error('Web Crypto is unavailable. Open Mines Lab on localhost or a secure (HTTPS) page in a modern browser.');
    }
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
  }

  function hexToBytes(hex) {
    if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
      throw new Error('The server seed must be an even-length hexadecimal string.');
    }
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  function secureRandomHex(byteLength) {
    const bytes = new Uint8Array(byteLength);
    crypto.getRandomValues(bytes);
    return bytesToHex(bytes);
  }

  async function sha256Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  function utf8Bytes(value) {
    return new TextEncoder().encode(value);
  }

  async function createSeedPair(clientSeed = secureRandomHex(8)) {
    const serverSeed = secureRandomHex(SEED_BYTES);
    const serverSeedBytes = hexToBytes(serverSeed);
    const serverSeedHash = await sha256Hex(serverSeedBytes);
    return { clientSeed, serverSeed, serverSeedHash, roundsMade: 0, lastRound: null, createdAt: Date.now() };
  }

  function svgGem() {
    return '<svg class="tile-gem" viewBox="0 0 48 48" aria-hidden="true"><path d="M12 7h24l8 11-20 24L4 18 12 7Z" fill="#46e88d"/><path d="M12 7 4 18h40L36 7H12Z" fill="#a8ffd0" opacity=".86"/><path d="m4 18 20 24V18H4Z" fill="#21be73"/><path d="M24 18v24l20-24H24Z" fill="#1eaa75"/><path d="m12 7 4 11 8-11 8 11 4-11" fill="none" stroke="#d1ffe4" stroke-width="1.4" opacity=".8"/></svg>';
  }

  function svgMine() {
    return '<svg class="tile-mine" viewBox="0 0 48 48" aria-hidden="true"><g fill="none" stroke="#ffb1b7" stroke-width="3.5" stroke-linecap="round"><path d="M24 4v7M24 37v7M4 24h7M37 24h7M10 10l5 5M33 33l5 5M38 10l-5 5M15 33l-5 5"/></g><circle cx="24" cy="24" r="13" fill="#ff7884"/><circle cx="19" cy="19" r="4" fill="#ffd5d8" opacity=".85"/><path d="M18 27c3 3 9 3 12 0" fill="none" stroke="#9c3546" stroke-width="2" stroke-linecap="round"/></svg>';
  }

  function setBoardStatus(message, kind = 'normal') {
    elements.boardStatusText.textContent = message;
    elements.boardStatus.classList.toggle('is-success', kind === 'success');
    elements.boardStatus.classList.toggle('is-danger', kind === 'danger');
  }

  function showToast(message) {
    window.clearTimeout(state.toastTimer);
    elements.toast.textContent = message;
    elements.toast.classList.add('is-visible');
    state.toastTimer = window.setTimeout(() => elements.toast.classList.remove('is-visible'), 2100);
  }

  function setModalOpen(modal, open) {
    if (open) {
      state.previousFocus = document.activeElement;
      modal.classList.add('is-open');
      modal.setAttribute('aria-hidden', 'false');
      document.body.classList.add('modal-open');
      const dialog = modal.querySelector('[role="dialog"]');
      window.setTimeout(() => dialog?.focus(), 0);
    } else {
      modal.classList.remove('is-open');
      modal.setAttribute('aria-hidden', 'true');
      if (!document.querySelector('.modal-backdrop.is-open')) document.body.classList.remove('modal-open');
      state.previousFocus?.focus?.();
    }
  }

  function openFairnessModal() {
    updateSeedDisplay();
    setModalOpen(elements.fairnessModal, true);
  }

  function updateSeedDisplay(refreshSuggestedClientSeed = false) {
    elements.activeClientSeed.value = state.currentPair.clientSeed;
    elements.activeServerHash.value = state.currentPair.serverSeedHash;
    elements.roundsWithPair.textContent = String(state.roundsMade);
    if (refreshSuggestedClientSeed) elements.newClientSeed.value = secureRandomHex(8);
  }

  function updateMineCountNote() {
    const count = Number(elements.mineCount.value);
    elements.mineCountNote.textContent = `${count} of 24`;
    if (!state.currentRound || state.currentRound.ended) {
      elements.safeCount.innerHTML = `0 <i>/</i> ${BOARD_SIZE - count}`;
    }
  }

  function createBoardTiles() {
    elements.board.replaceChildren();
    for (let index = 0; index < BOARD_SIZE; index += 1) {
      const tile = document.createElement('button');
      tile.type = 'button';
      tile.className = 'tile';
      tile.dataset.index = String(index);
      tile.setAttribute('aria-label', `Tile ${index + 1}, covered`);
      tile.textContent = ''; // Covered tiles stay visually blank, like the supplied reference.
      tile.addEventListener('click', () => revealTileWithHitTracking(index));
      elements.board.append(tile);
    }
  }

  function updateSafeCounter() {
    const mineCount = state.currentRound ? state.currentRound.mineCount : Number(elements.mineCount.value);
    const safeTotal = BOARD_SIZE - mineCount;
    const safeRevealed = state.currentRound ? state.currentRound.revealedSafe.size : 0;
    elements.safeCount.innerHTML = `${safeRevealed} <i>/</i> ${safeTotal}`;
  }

  function disableAllTiles() {
    elements.board.querySelectorAll('.tile').forEach(tile => { tile.disabled = true; });
  }

  function revealTile(index) {
    const round = state.currentRound;
    if (!round || round.ended || round.revealed.has(index)) return;

    round.revealed.add(index);
    const tile = elements.board.querySelector(`[data-index="${index}"]`);
    if (!tile) return;

    if (round.minePositions.has(index)) {
      round.ended = true;
      revealAllTiles(round, true);
      setBoardStatus(`Round ended — tile ${index + 1} contained a mine. Start a new demo round to try another board.`, 'danger');
      elements.sideStatusText.textContent = 'Demo round ended';
      updateSafeCounter();
      return;
    }

    round.revealedSafe.add(index);
    tile.classList.add('revealed-safe');
    tile.innerHTML = svgGem();
    tile.disabled = true;
    tile.setAttribute('aria-label', `Tile ${index + 1}, safe`);
    updateSafeCounter();

    if (round.revealedSafe.size === BOARD_SIZE - round.mineCount) {
      round.ended = true;
      revealAllTiles(round, false);
      setBoardStatus('Board cleared — all safe tiles were found. This demo round is complete.', 'success');
      elements.sideStatusText.textContent = 'Demo round completed';
    } else {
      const remaining = BOARD_SIZE - round.mineCount - round.revealedSafe.size;
      setBoardStatus(`Safe tile revealed. ${remaining} safe tile${remaining === 1 ? '' : 's'} remain hidden.`);
      elements.sideStatusText.textContent = 'Safe tile revealed';
    }
  }

  function revealAllTiles(round, afterMineHit) {
    elements.board.querySelectorAll('.tile').forEach((tile, index) => {
      const alreadyRevealedSafe = round.revealedSafe.has(index);
      const isMine = round.minePositions.has(index);
      tile.disabled = true;
      if (isMine) {
        tile.classList.remove('revealed-safe', 'revealed-empty');
        tile.classList.add('revealed-mine');
        tile.innerHTML = svgMine();
        tile.setAttribute('aria-label', `Tile ${index + 1}, mine`);
      } else if (!alreadyRevealedSafe) {
        tile.classList.add('revealed-empty');
        tile.innerHTML = svgGem();
        tile.setAttribute('aria-label', `Tile ${index + 1}, safe, revealed at round end`);
      }
    });
    if (afterMineHit) {
      const hit = elements.board.querySelector(`[data-index="${round.hitIndex}"]`);
      if (hit) hit.classList.add('hit-mine');
    }
  }

  async function startNewRound() {
    assertCryptoSupport();
    const mineCount = Number(elements.mineCount.value);
    if (!Number.isInteger(mineCount) || mineCount < 1 || mineCount > MAX_MINES) {
      showToast('Choose between 1 and 24 mines.');
      return;
    }

    const nonce = state.roundsMade + 1;
    const positions = await deriveMinePositions({
      serverSeed: state.currentPair.serverSeed,
      clientSeed: state.currentPair.clientSeed,
      nonce,
      mineCount
    });

    state.roundsMade = nonce;
    state.currentPair.roundsMade = nonce;
    state.currentPair.lastRound = { nonce, mineCount, minePositions: [...positions], completedAt: null };
    state.currentRound = {
      nonce,
      mineCount,
      minePositions: new Set(positions),
      revealed: new Set(),
      revealedSafe: new Set(),
      ended: false,
      hitIndex: null
    };

    createBoardTiles();
    updateSafeCounter();
    updateSeedDisplay();
    elements.sideStatusText.textContent = `Round ${nonce} ready`;
    setBoardStatus(`Round ${nonce} is ready. Reveal a tile to explore the board.`);
  }

  function revealTileWithHitTracking(index) {
    if (state.currentRound?.minePositions.has(index)) state.currentRound.hitIndex = index;
    revealTile(index);
  }

  /*
   * Uniform random integer in [0, upperBound). Using rejection sampling avoids
   * modulo bias. Values in the incomplete tail of the 2^32 range are discarded.
   */
  async function uniformIndex(nextUint32, upperBound) {
    const range = 0x100000000;
    const limit = Math.floor(range / upperBound) * upperBound;
    let value;
    do { value = await nextUint32(); } while (value >= limit);
    return value % upperBound;
  }

  async function deriveMinePositions({ serverSeed, clientSeed, nonce, mineCount }) {
    if (!Number.isInteger(nonce) || nonce < 1) throw new Error('Round nonce must be a positive integer.');
    if (!Number.isInteger(mineCount) || mineCount < 1 || mineCount > MAX_MINES) throw new Error('Mine count must be between 1 and 24.');
    if (typeof clientSeed !== 'string' || clientSeed.length < 1 || clientSeed.length > 64) throw new Error('Client seed must contain 1 to 64 characters.');

    const keyBytes = hexToBytes(serverSeed);
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    let blockCounter = 0;
    let digest = new Uint8Array(0);
    let digestOffset = 0;

    async function nextUint32() {
      if (digestOffset + 4 > digest.length) {
        const message = `${ALGORITHM_PREFIX}|${clientSeed}|${nonce}|${blockCounter}`;
        digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8Bytes(message)));
        blockCounter += 1;
        digestOffset = 0;
      }
      const value = (
        (digest[digestOffset] * 0x1000000) +
        (digest[digestOffset + 1] << 16) +
        (digest[digestOffset + 2] << 8) +
        digest[digestOffset + 3]
      ) >>> 0;
      digestOffset += 4;
      return value;
    }

    const pool = Array.from({ length: BOARD_SIZE }, (_, index) => index);
    for (let i = 0; i < mineCount; i += 1) {
      const chosenOffset = await uniformIndex(nextUint32, BOARD_SIZE - i);
      const chosenIndex = i + chosenOffset;
      [pool[i], pool[chosenIndex]] = [pool[chosenIndex], pool[i]];
    }
    return pool.slice(0, mineCount).sort((a, b) => a - b);
  }

  async function rotateSeedPair() {
    const requestedClientSeed = elements.newClientSeed.value.trim();
    if (!requestedClientSeed || requestedClientSeed.length > 64) {
      elements.seedFeedback.textContent = 'Enter a client seed between 1 and 64 characters.';
      elements.seedFeedback.style.color = '#ff9da5';
      return;
    }

    assertCryptoSupport();
    elements.changeSeed.disabled = true;
    elements.changeSeed.textContent = 'Working…';
    try {
      state.archivedPairs.unshift({
        clientSeed: state.currentPair.clientSeed,
        serverSeed: state.currentPair.serverSeed,
        serverSeedHash: state.currentPair.serverSeedHash,
        roundsMade: state.roundsMade,
        lastRound: state.currentPair.lastRound ? { ...state.currentPair.lastRound } : null,
        createdAt: state.currentPair.createdAt
      });
      // Keep a small in-memory history for this demonstration session.
      state.archivedPairs = state.archivedPairs.slice(0, 12);
      state.currentPair = await createSeedPair(requestedClientSeed);
      state.roundsMade = 0;
      state.currentRound = null;
      createBoardTiles();
      disableAllTiles();
      updateSeedDisplay(true);
      updateSafeCounter();
      elements.sideStatusText.textContent = 'Fresh seed pair ready';
      setBoardStatus('Seed pair changed. Press “New Round” to create a fresh board.');
      populateArchivedPairs();
      elements.seedFeedback.textContent = 'New local seed pair created successfully.';
      elements.seedFeedback.style.color = '#9cebb5';
      showToast('Seed pair rotated.');
    } catch (error) {
      elements.seedFeedback.textContent = error.message;
      elements.seedFeedback.style.color = '#ff9da5';
    } finally {
      elements.changeSeed.disabled = false;
      elements.changeSeed.textContent = 'Change';
    }
  }

  function populateArchivedPairs() {
    const previousValue = elements.savedPairSelect.value;
    elements.savedPairSelect.replaceChildren();
    if (state.archivedPairs.length === 0) {
      const empty = document.createElement('option');
      empty.value = '';
      empty.textContent = 'No previous pair saved yet';
      elements.savedPairSelect.append(empty);
      elements.loadPair.disabled = true;
      return;
    }
    state.archivedPairs.forEach((pair, index) => {
      const option = document.createElement('option');
      option.value = String(index);
      const date = new Date(pair.createdAt).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      option.textContent = `Pair ${state.archivedPairs.length - index} · ${date} · ${pair.roundsMade} round${pair.roundsMade === 1 ? '' : 's'}`;
      elements.savedPairSelect.append(option);
    });
    elements.loadPair.disabled = false;
    if (previousValue && Number(previousValue) < state.archivedPairs.length) elements.savedPairSelect.value = previousValue;
  }

  function loadSelectedPair() {
    const selectedIndex = Number(elements.savedPairSelect.value);
    const pair = state.archivedPairs[selectedIndex];
    if (!pair || !Number.isInteger(selectedIndex)) {
      showToast('There is no saved previous pair to load.');
      return;
    }
    elements.verifyServerSeed.value = pair.serverSeed;
    elements.verifyServerHash.value = pair.serverSeedHash;
    elements.verifyClientSeed.value = pair.clientSeed;
    if (pair.lastRound) {
      elements.verifyNonce.value = String(pair.lastRound.nonce);
      elements.verifyMineCount.value = String(pair.lastRound.mineCount);
    } else {
      elements.verifyNonce.value = pair.roundsMade > 0 ? String(pair.roundsMade) : '1';
      elements.verifyMineCount.value = elements.mineCount.value;
    }
    clearVerifyResult();
    showToast('Previous seed pair loaded into Verify.');
  }

  function clearVerifyResult() {
    elements.verifyResult.hidden = true;
    elements.verifyResult.classList.remove('is-error');
    elements.minePositionWrap.hidden = true;
    elements.minePositionList.replaceChildren();
  }

  async function verifySeedPair() {
    clearVerifyResult();
    try {
      assertCryptoSupport();
      const serverSeed = elements.verifyServerSeed.value.trim().toLowerCase();
      const expectedHash = elements.verifyServerHash.value.trim().toLowerCase();
      const clientSeed = elements.verifyClientSeed.value.trim();
      const nonce = Number(elements.verifyNonce.value);
      const mineCount = Number(elements.verifyMineCount.value);
      const serverSeedBytes = hexToBytes(serverSeed);
      if (expectedHash.length !== 64 || !/^[0-9a-f]{64}$/.test(expectedHash)) {
        throw new Error('The published server-seed hash must be 64 hexadecimal characters.');
      }
      const actualHash = await sha256Hex(serverSeedBytes);
      if (actualHash !== expectedHash) {
        showVerifyError('Hash mismatch. The revealed server seed does not match the published SHA-256 hash. Mine positions were not accepted.');
        return;
      }

      const minePositions = await deriveMinePositions({ serverSeed, clientSeed, nonce, mineCount });
      showVerifySuccess(actualHash, minePositions);
    } catch (error) {
      showVerifyError(error.message || 'Unable to verify these values. Check the inputs and try again.');
    }
  }

  function showVerifyError(message) {
    elements.verifyResult.hidden = false;
    elements.verifyResult.classList.add('is-error');
    elements.verifyResultIcon.textContent = '×';
    elements.verifyResultTitle.textContent = 'Verification failed';
    elements.verifyResultMessage.textContent = message;
    elements.minePositionWrap.hidden = true;
  }

  function showVerifySuccess(hash, minePositions) {
    elements.verifyResult.hidden = false;
    elements.verifyResult.classList.remove('is-error');
    elements.verifyResultIcon.textContent = '✓';
    elements.verifyResultTitle.textContent = 'Hash verified';
    elements.verifyResultMessage.textContent = `The recalculated SHA-256 hash matches the published hash (${hash.slice(0, 16)}…). The same inputs reproduce the mine positions below.`;
    elements.minePositionWrap.hidden = false;
    elements.minePositionList.replaceChildren();
    minePositions.forEach(index => {
      const chip = document.createElement('span');
      chip.className = 'mine-chip';
      chip.textContent = String(index + 1).padStart(2, '0');
      elements.minePositionList.append(chip);
    });
  }

  async function copyInputValue(inputId) {
    const input = document.getElementById(inputId);
    if (!input || !input.value) {
      showToast('There is nothing to copy yet.');
      return;
    }
    try {
      if (navigator.clipboard?.writeText && window.isSecureContext) {
        await navigator.clipboard.writeText(input.value);
      } else {
        input.focus();
        input.select();
        const copied = document.execCommand('copy');
        input.setSelectionRange(0, 0);
        if (!copied) throw new Error('Clipboard unavailable');
      }
      showToast('Copied to clipboard.');
    } catch {
      input.focus();
      input.select();
      showToast('Select the highlighted text and copy it manually.');
    }
  }

  function switchTab(tabName) {
    const isSeeds = tabName === 'seeds';
    document.querySelectorAll('.tab-button').forEach(button => {
      const active = button.dataset.tab === tabName;
      button.classList.toggle('is-active', active);
      button.setAttribute('aria-selected', String(active));
      button.tabIndex = active ? 0 : -1;
    });
    document.getElementById('seeds-panel').hidden = !isSeeds;
    document.getElementById('seeds-panel').classList.toggle('is-active', isSeeds);
    document.getElementById('verify-panel').hidden = isSeeds;
    document.getElementById('verify-panel').classList.toggle('is-active', !isSeeds);
  }

  function setInitialBoardDisabled() {
    createBoardTiles();
    disableAllTiles();
    updateSafeCounter();
  }

  function handleModalBackdropClick(event) {
    if (event.target.classList.contains('modal-backdrop')) setModalOpen(event.target, false);
  }

  function attachEventListeners() {
    elements.newRound.addEventListener('click', async () => {
      elements.newRound.disabled = true;
      try {
        await startNewRound();
      } catch (error) {
        setBoardStatus(error.message || 'Unable to start a round in this browser.', 'danger');
        showToast(error.message || 'Unable to start a round.');
      } finally {
        elements.newRound.disabled = false;
      }
    });

    elements.mineCount.addEventListener('change', () => {
      updateMineCountNote();
      if (state.currentRound && !state.currentRound.ended) {
        setBoardStatus('Mine count changed. Start a new round to apply it to a fresh board.');
      }
    });

    elements.fairnessOpen.addEventListener('click', openFairnessModal);
    elements.infoOpen.addEventListener('click', () => setModalOpen(elements.infoModal, true));
    document.querySelectorAll('[data-close-modal]').forEach(button => {
      button.addEventListener('click', () => setModalOpen(document.getElementById(button.dataset.closeModal), false));
    });
    [elements.fairnessModal, elements.infoModal].forEach(modal => modal.addEventListener('click', handleModalBackdropClick));

    document.querySelectorAll('.tab-button').forEach(button => {
      button.addEventListener('click', () => switchTab(button.dataset.tab));
      button.addEventListener('keydown', event => {
        if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
          event.preventDefault();
          const nextTab = button.dataset.tab === 'seeds' ? 'verify' : 'seeds';
          switchTab(nextTab);
          document.querySelector(`[data-tab="${nextTab}"]`).focus();
        }
      });
    });

    elements.changeSeed.addEventListener('click', rotateSeedPair);
    elements.loadPair.addEventListener('click', loadSelectedPair);
    elements.verifyButton.addEventListener('click', verifySeedPair);
    document.querySelectorAll('[data-copy-input]').forEach(button => {
      button.addEventListener('click', () => copyInputValue(button.dataset.copyInput));
    });

    elements.motionToggle.addEventListener('click', () => {
      const enabled = !document.body.classList.contains('reduce-motion');
      document.body.classList.toggle('reduce-motion', enabled);
      elements.motionToggle.setAttribute('aria-pressed', String(enabled));
      elements.motionToggle.title = enabled ? 'Turn off reduced motion' : 'Toggle reduced motion';
      showToast(enabled ? 'Reduced motion enabled.' : 'Reduced motion disabled.');
    });

    document.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        const openModal = document.querySelector('.modal-backdrop.is-open');
        if (openModal) setModalOpen(openModal, false);
      }
    });
  }

  async function initialize() {
    try {
      assertCryptoSupport();
      state.currentPair = await createSeedPair();
      attachEventListeners();
      setInitialBoardDisabled();
      updateSeedDisplay(true);
      updateMineCountNote();
      populateArchivedPairs();
      elements.loadPair.disabled = true;
    } catch (error) {
      attachEventListeners();
      elements.newRound.disabled = true;
      elements.changeSeed.disabled = true;
      setBoardStatus(error.message || 'Web Crypto is required to run this demonstration.', 'danger');
      elements.sideStatusText.textContent = 'Browser compatibility issue';
      elements.activeClientSeed.value = 'Web Crypto unavailable';
      elements.activeServerHash.value = 'Open this page on localhost or HTTPS';
      showToast('Web Crypto unavailable. Use localhost or HTTPS.');
    }
  }

  initialize();
})();
