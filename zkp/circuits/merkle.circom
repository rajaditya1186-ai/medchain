pragma circom 2.0.0;

include "poseidon.circom";

template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

template MerkleTreeInclusionProof(depth) {
    signal input leaf;
    signal input path_elements[depth];
    signal input path_indices[depth];
    signal output root;

    signal level_hashes[depth + 1];
    level_hashes[0] <== leaf;

    component muxes[depth];
    component hashers[depth];

    for (var i = 0; i < depth; i++) {
        muxes[i] = DualMux();
        muxes[i].in[0] <== level_hashes[i];
        muxes[i].in[1] <== path_elements[i];
        muxes[i].s <== path_indices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== muxes[i].out[0];
        hashers[i].inputs[1] <== muxes[i].out[1];

        level_hashes[i + 1] <== hashers[i].out;
    }

    root <== level_hashes[depth];
}
