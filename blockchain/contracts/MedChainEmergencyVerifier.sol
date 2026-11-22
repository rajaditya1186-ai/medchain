pragma solidity >=0.7.0 <0.9.0;
contract Groth16Verifier {
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 constant alphax  = 9153667418083502801373737442628180281326046990832688049044973319108697690908;
    uint256 constant alphay  = 17362898536496808548609229083336647076014515422801619147850833621672946760265;
    uint256 constant betax1  = 15312704706658956132018800903708684180403837581661685794829708975504426503939;
    uint256 constant betax2  = 2786414838849883020622172572467683651519149087464318295700654125382902302748;
    uint256 constant betay1  = 5265790228348898932743445066244675250900614494050765564287002541960221619480;
    uint256 constant betay2  = 17658571387099564995922854369587572278257500052609614019428927211673452970508;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 521350169915071886439666442319552365877359771785094113674044736752086849984;
    uint256 constant deltax2 = 10662628597749898335801248718937347339149186961259453754056123658747015032063;
    uint256 constant deltay1 = 12665186014504525722265477456582142219961608880592726924303085417920543925052;
    uint256 constant deltay2 = 8401590732918202449853943539553358452592645728271899386017673630079207677059;
    uint256 constant IC0x = 14742282021135568996010926667553607157437805782007260922304713889815065561384;
    uint256 constant IC0y = 10065506555743000906819651274688789813859972006061207275049529834074043232517;
    uint256 constant IC1x = 2928908689527466030242360260073695955590309978592139428505744473951230038713;
    uint256 constant IC1y = 2359545838178067602697506344655348207043578512249183253998220286792675272767;
    uint256 constant IC2x = 16921891739628152804520658737972935152488106731363651519329657999656919671537;
    uint256 constant IC2y = 16873652656670978748607351777131192492626227103137940988363791156379522663046;
    uint256 constant IC3x = 18945380226073085178011858113638821647766653745749990058039004791636060070632;
    uint256 constant IC3y = 11639094504280492635642815590763144313807456019779183417052959042817429579031;
    uint256 constant IC4x = 12309355515923210667394742378518344160004895080104258388641457401413235477433;
    uint256 constant IC4y = 4915134008851451853300464230098157785767569931785045022491843826543717567257;
    uint256 constant IC5x = 16660223194268284877156620734286827686857814193590445352381661239891723653200;
    uint256 constant IC5y = 9746573914939778776108667785002393270546503979265202984929297790550626200956;
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;
    uint16 constant pLastMem = 896;
    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[5] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)
                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)
                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))
                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)
                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)
                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)
                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)
                isOk := and(success, mload(_pPairing))
            }
            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))
            checkField(calldataload(add(_pubSignals, 0)))
            checkField(calldataload(add(_pubSignals, 32)))
            checkField(calldataload(add(_pubSignals, 64)))
            checkField(calldataload(add(_pubSignals, 96)))
            checkField(calldataload(add(_pubSignals, 128)))
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)
            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }

contract MedChainEmergencyVerifier is Groth16Verifier {}
