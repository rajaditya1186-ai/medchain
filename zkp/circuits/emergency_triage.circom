pragma circom 2.0.0;

include "poseidon.circom";
include "merkle.circom";

template EmergencyTriage(depth) {
    signal input credential_secret;
    signal input license_salt;
    signal input path_elements[depth];
    signal input path_indices[depth];

    signal output nullifier;

    signal input merkle_root;
    signal input record_id_hash;
    signal input doctor_id_hash;
    signal input issued_at;

    component leafHasher = Poseidon(2);
    leafHasher.inputs[0] <== credential_secret;
    leafHasher.inputs[1] <== license_salt;

    component treeVerifier = MerkleTreeInclusionProof(depth);
    treeVerifier.leaf <== leafHasher.out;
    for (var i = 0; i < depth; i++) {
        treeVerifier.path_elements[i] <== path_elements[i];
        treeVerifier.path_indices[i] <== path_indices[i];
    }
    treeVerifier.root === merkle_root;

    component nullifierHasher = Poseidon(3);
    nullifierHasher.inputs[0] <== credential_secret;
    nullifierHasher.inputs[1] <== record_id_hash;
    nullifierHasher.inputs[2] <== issued_at;
    nullifier <== nullifierHasher.out;

    signal doctor_bind;
    doctor_bind <== doctor_id_hash * doctor_id_hash;
}

component main {public [merkle_root, record_id_hash, doctor_id_hash, issued_at]} = EmergencyTriage(8);
