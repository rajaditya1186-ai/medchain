const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  const network = hre.network.name;
  const [deployer] = await hre.ethers.getSigners();

  const MedChainLedger = await hre.ethers.getContractFactory("MedChainLedger");
  const ledger = await MedChainLedger.deploy();
  await ledger.waitForDeployment();

  const contractAddress = await ledger.getAddress();

  const artifactPath = path.join(__dirname, "../artifacts/contracts/MedChainLedger.sol/MedChainLedger.json");
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));

  const deploymentInfo = {
    network: network,
    chainId: (await hre.ethers.provider.getNetwork()).chainId.toString(),
    contractAddress: contractAddress,
    deployer: deployer.address,
    deployedAt: new Date().toISOString(),
    abi: artifact.abi
  };

  const outputDir = path.join(__dirname, "../deployments");
  if (!fs.existsSync(outputDir)) {
    fs.mkdirSync(outputDir, { recursive: true });
  }

  const deploymentFile = path.join(outputDir, `${network}.json`);
  fs.writeFileSync(deploymentFile, JSON.stringify(deploymentInfo, null, 2));

  const backendConfigDir = path.join(__dirname, "../../backend/app/blockchain");
  if (!fs.existsSync(backendConfigDir)) {
    fs.mkdirSync(backendConfigDir, { recursive: true });
  }
  const backendFile = path.join(backendConfigDir, "contract_metadata.json");
  fs.writeFileSync(backendFile, JSON.stringify(deploymentInfo, null, 2));
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});