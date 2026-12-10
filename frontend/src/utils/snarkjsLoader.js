let snarkjsPromise = null;
let cachedWasmBuf = null;
let cachedZkeyBuf = null;
let cachedMerkleTree = null;
let preloadPromise = null;

export function ensureSnarkjs() {
  if (typeof window !== 'undefined' && window.snarkjs && window.snarkjs.groth16) {
    return Promise.resolve(window.snarkjs);
  }
  if (snarkjsPromise) {
    return snarkjsPromise;
  }

  snarkjsPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-medchain-snarkjs="true"]');
    if (existing) {
      if (window.snarkjs && window.snarkjs.groth16) {
        resolve(window.snarkjs);
        return;
      }
      existing.addEventListener('load', () => {
        if (window.snarkjs && window.snarkjs.groth16) {
          resolve(window.snarkjs);
        } else {
          snarkjsPromise = null;
          reject(new Error('snarkjs loaded without groth16 module.'));
        }
      });
      existing.addEventListener('error', () => {
        snarkjsPromise = null;
        reject(new Error('Failed to load snarkjs prover script.'));
      });
      return;
    }

    const script = document.createElement('script');
    script.src = '/snarkjs.min.js';
    script.async = true;
    script.dataset.medchainSnarkjs = 'true';
    script.onload = () => {
      if (window.snarkjs && window.snarkjs.groth16) {
        resolve(window.snarkjs);
      } else {
        snarkjsPromise = null;
        reject(new Error('snarkjs is not initialized. Please paste proof JSON from CLI script.'));
      }
    };
    script.onerror = () => {
      snarkjsPromise = null;
      reject(new Error('Failed to load /snarkjs.min.js. Please paste proof JSON from CLI script.'));
    };
    document.head.appendChild(script);
  });

  return snarkjsPromise;
}

export async function preloadZkpArtifacts() {
  if (cachedWasmBuf && cachedWasmBuf.byteLength > 0 && cachedZkeyBuf && cachedZkeyBuf.byteLength > 0 && cachedMerkleTree) {
    await ensureSnarkjs().catch(() => null);
    return { wasm: cachedWasmBuf, zkey: cachedZkeyBuf, treeData: cachedMerkleTree };
  }
  if (preloadPromise) {
    return preloadPromise;
  }
  preloadPromise = (async () => {
    try {
      const [, wasmRes, zkeyRes, treeRes] = await Promise.all([
        ensureSnarkjs().catch(() => null),
        fetch('/zkp/emergency_triage.wasm'),
        fetch('/zkp/emergency_triage_final.zkey'),
        fetch('/zkp/merkle_tree.json')
      ]);
      if (wasmRes.ok && zkeyRes.ok) {
        const [wasmArr, zkeyArr] = await Promise.all([
          wasmRes.arrayBuffer(),
          zkeyRes.arrayBuffer()
        ]);
        cachedWasmBuf = new Uint8Array(wasmArr);
        cachedZkeyBuf = new Uint8Array(zkeyArr);
      }
      if (treeRes.ok) {
        cachedMerkleTree = await treeRes.json();
      }
      return {
        wasm: cachedWasmBuf || '/zkp/emergency_triage.wasm',
        zkey: cachedZkeyBuf || '/zkp/emergency_triage_final.zkey',
        treeData: cachedMerkleTree
      };
    } catch {
      preloadPromise = null;
      return {
        wasm: '/zkp/emergency_triage.wasm',
        zkey: '/zkp/emergency_triage_final.zkey',
        treeData: cachedMerkleTree
      };
    }
  })();
  return preloadPromise;
}

function cloneArtifactForProver(artifact) {
  if (artifact instanceof Uint8Array && artifact.byteLength > 0) {
    return new Uint8Array(artifact);
  }
  return artifact;
}

export async function proveEmergencyTriage(circuitInput) {
  const [snarkjs, artifacts] = await Promise.all([
    ensureSnarkjs(),
    preloadZkpArtifacts()
  ]);

  const runProve = (singleThread) => {
    const wasmInput = cloneArtifactForProver(artifacts.wasm);
    const zkeyInput = cloneArtifactForProver(artifacts.zkey);
    return singleThread
      ? snarkjs.groth16.fullProve(circuitInput, wasmInput, zkeyInput, undefined, undefined, { singleThread: true })
      : snarkjs.groth16.fullProve(circuitInput, wasmInput, zkeyInput);
  };

  let timerId;
  try {
    return await Promise.race([
      runProve(false),
      new Promise((_, reject) => {
        timerId = setTimeout(() => reject(new Error('WORKER_PROVE_TIMEOUT')), 4500);
      })
    ]);
  } catch {
    return await runProve(true);
  } finally {
    if (timerId) clearTimeout(timerId);
  }
}
