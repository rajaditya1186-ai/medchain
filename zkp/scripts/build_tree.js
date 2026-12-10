const fs = require('fs');
const path = require('path');

let circomlibjs;
try {
  circomlibjs = require('circomlibjs');
} catch (e) {
  try {
    circomlibjs = require(path.resolve(__dirname, '../../blockchain/node_modules/circomlibjs'));
  } catch (e2) {
    circomlibjs = require(path.resolve(__dirname, '../node_modules/circomlibjs'));
  }
}
const { buildPoseidon } = circomlibjs;

async function main() {
  const poseidon = await buildPoseidon();
  const F = poseidon.F;

  const credentials = [
    {
      id: "EMERGENCY-DOC-001",
      secret: "11223344556677889900112233445566",
      salt: "99887766554433221100998877665544"
    },
    {
      id: "EMERGENCY-DOC-002",
      secret: "22334455667788990011223344556677",
      salt: "88776655443322110099887766554433"
    },
    {
      id: "EMERGENCY-DOC-003",
      secret: "33445566778899001122334455667788",
      salt: "77665544332211009988776655443322"
    },
    {
      id: "EMERGENCY-DOC-004",
      secret: "44556677889900112233445566778899",
      salt: "66554433221100998877665544332211"
    }
  ];

  const DEPTH = 8;
  const CAPACITY = 256;
  const leaves = new Array(CAPACITY);

  const registeredCredentials = [];

  for (let i = 0; i < credentials.length; i++) {
    const cred = credentials[i];
    const secBig = BigInt(cred.secret);
    const saltBig = BigInt(cred.salt);
    const leafHash = poseidon([secBig, saltBig]);
    leaves[i] = leafHash;
    registeredCredentials.push({
      id: cred.id,
      index: i,
      secret: cred.secret,
      salt: cred.salt,
      leaf: F.toString(leafHash)
    });
  }

  // Empty slots must hold a value with no known Poseidon preimage. Using
  // Poseidon(0, 0) here would let anyone prove membership with secret=0, salt=0.
  const emptyLeaf = F.e(0n);
  for (let i = credentials.length; i < CAPACITY; i++) {
    leaves[i] = emptyLeaf;
  }

  const treeLevels = [leaves];
  let currentLevel = leaves;

  for (let level = 0; level < DEPTH; level++) {
    const nextLevel = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i];
      const right = currentLevel[i + 1];
      const parent = poseidon([left, right]);
      nextLevel.push(parent);
    }
    treeLevels.push(nextLevel);
    currentLevel = nextLevel;
  }

  const merkleRoot = F.toString(treeLevels[DEPTH][0]);

  for (const cred of registeredCredentials) {
    let idx = cred.index;
    const pathElements = [];
    const pathIndices = [];

    for (let level = 0; level < DEPTH; level++) {
      const isRight = idx % 2;
      pathIndices.push(isRight);
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      const siblingNode = treeLevels[level][siblingIdx];
      pathElements.push(F.toString(siblingNode));
      idx = Math.floor(idx / 2);
    }

    cred.path_elements = pathElements;
    cred.path_indices = pathIndices;
  }

  const outputData = {
    environment: "development-only-synthetic",
    _warning: "SYNTHETIC DEVELOPMENT-ONLY DEMO CREDENTIALS - EXCLUDED FROM PRODUCTION BUILDS",
    depth: DEPTH,
    capacity: CAPACITY,
    merkle_root: merkleRoot,
    leaves_count: credentials.length,
    leaves: leaves.map(l => F.toString(l)),
    credentials: registeredCredentials
  };

  const buildDir = path.resolve(__dirname, '../build');
  if (!fs.existsSync(buildDir)) {
    fs.mkdirSync(buildDir, { recursive: true });
  }

  const outputPath = path.join(buildDir, 'merkle_tree.json');
  fs.writeFileSync(outputPath, JSON.stringify(outputData, null, 2), 'utf-8');

  const frontendDir = path.resolve(__dirname, '../../frontend/public/zkp');
  if (!fs.existsSync(frontendDir)) {
    fs.mkdirSync(frontendDir, { recursive: true });
  }
  fs.writeFileSync(path.join(frontendDir, 'merkle_tree.json'), JSON.stringify(outputData, null, 2), 'utf-8');

  console.log(`Merkle tree built successfully: root = ${merkleRoot}`);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
