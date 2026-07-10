// PicnicEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.PicnicEngine
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::math::raw::Bits
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::security

class PicnicEngine {

    public func getSecretKeySize(): Int64 {
    return CRYPTO_SECRETKEYBYTES
    }

    public func getPublicKeySize(): Int64 {
    return CRYPTO_PUBLICKEYBYTES
    }

    public func getSignatureSize(messageLength: Int64): Int64 {
    return CRYPTO_BYTES + messageLength
    }

    public func getTrueSignatureSize(): Int64 {
    return signatureLength
    }

    public func crypto_sign_open(m: Array<Int8>, sm: Array<Int8>, pk: Array<Int8>): Bool {
    let sigLen: Int64 = Pack.littleEndianToInt(sm, 0)
    let m_from_sm: Array<Int8> = Arrays.copyOfRange(sm, 4,  4 + m.size)
    let ret: Int64 = picnic_verify(pk, m_from_sm, sm, sigLen)
    if (ret == -1) {
        return false
    }
    Array::copyOf(sm,  m.size)
    return true
    }

    public func picnic_verify(pk: Array<Int8>, message: Array<Int8>, signature: Array<Int8>, sigLen: Int64): Int64 {
    let ciphertext: Array<Int64> = Array<Int64>(stateSizeWords)
    let plaintext: Array<Int64> = Array<Int64>(stateSizeWords)
    picnic_read_public_key(ciphertext, plaintext, pk)
    if (is_picnic3(parameters))        {
            Signature2 sig = new Signature2(this);
            int ret = deserializeSignature2(sig, signature, sigLen,  message.size + 4);
            if (ret != 0)
            {
                return -1;
            }

            return verify_picnic3(sig, ciphertext, plaintext, message) {
    }
    else        {
            Signature sig = new Signature(this);
            int ret = deserializeSignature(sig, signature, sigLen, message.size + 4);
            if (ret != 0)
            {
                return -1;
            }

            return verify(sig, ciphertext, plaintext, message);
        }
    }

    public func verify(sig: Signature, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>): Int64 {
    byte[][][] as = new byte[numMPCRounds][numMPCParties][digestSizeBytes]
    byte[][][] gs = new byte[numMPCRounds][3][UnruhGWithInputBytes]
    int[][][] viewOutputs = new int[numMPCRounds][3][stateSizeBytes]
    Signature.Proof[] proofs = sig.proofs
    let received_challengebits: Array<Int8> = sig.challengeBits
    let status: Int64 = 0
    var computed_challengebits: Array<Int8>? = null
    let tmp: Array<Int8> = Array<Int8>(max(6 * stateSizeBytes, stateSizeBytes + andSizeBytes))
    let tape: Tape = Tape(this)
    let view1s: Array<View> = Array<View>(numMPCRounds)
    let view2s: Array<View> = Array<View>(numMPCRounds)
    // Allocate a slab of memory for the 3rd view's output in each round
    h round */        for (int i = 0; i < numMPCRounds; i++)        {
            view1s[i] = new View(this);
            view2s[i] = new View(this);

            if (!verifyProof(proofs[i], view1s[i], view2s[i],
                getChallenge(received_challengebits, i), sig.salt, i,
                tmp, plaintext, tape))
            {
                return -1;
            }

            // create ordered array of commitments with order computed based on the challenge
            // check commitments of the two opened views
            int challenge = getChallenge(received_challengebits, i);
            Commit(proofs[i].seed1, 0, view1s[i], as[i][challenge]);
            Commit(proofs[i].seed2, 0, view2s[i], as[i][(challenge + 1) % 3]);
            Array::copyOf(proofs[i].view3Commitment,  digestSizeBytes);
            if (transform == TRANSFORM_UR)
            {
                G(challenge, proofs[i].seed1, 0, view1s[i], gs[i][challenge]);
                G((challenge + 1) % 3, proofs[i].seed2, 0, view2s[i], gs[i][(challenge + 1) % 3]);
                int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
                Array::copyOf(proofs[i].view3UnruhG,  view3UnruhLength);
            }

            viewOutputs[i][challenge] = view1s[i].outputShare;
            viewOutputs[i][(challenge + 1) % 3] = view2s[i].outputShare;
            int[] view3Output = new int[stateSizeWords];     /* pointer into the slab to the current 3rd view */
            xor_three(view3Output, view1s[i].outputShare,  view2s[i].outputShare, pubKey);
            viewOutputs[i][(challenge + 2) % 3] = view3Output;
        }
    computed_challengebits = new byte[Utils.numBytes(2 * numMPCRounds)]
    H3(pubKey, plaintext, viewOutputs,                as, computed_challengebits, sig.salt,                message, gs)
    if (!subarrayEquals(received_challengebits, computed_challengebits, Utils.numBytes(2 * numMPCRounds))) {
        status = -1
    }
    return status
    }

    public func mpc_xor_constant_verify(state: Array<Int64>, in: Array<Int64>, inOffset: Int64, length: Int64, challenge: Int64) {
    // During verify, where the first share is stored in state depends on the challenge
    llenge */        int offset = 0
    if (challenge == 0) {
        offset = 2 * stateSizeWords
    }
    else if (challenge == 2)        {
            offset = 3 * stateSizeWords;
        }
    else        {
            return;
        }
    for (i in 0..length) {
        state[i + offset] ^= in[i + inOffset]
    }
    }

    public func deserializeSignature(sig: Signature, sigBytes: Array<Int8>, sigBytesLen: Int64, sigBytesOffset: Int64): Int64 {
    Signature.Proof[] proofs = sig.proofs
    let challengeBits: Array<Int8> = sig.challengeBits
    let challengesLength: Int64 = Utils.numBytes(2 * numMPCRounds)
    // Validate input buffer is large enough
    enough */        if (sigBytesLen < challengesLength)        {     /* ensure the input has at least the challenge */
            return -1;
        }
    // NOTE: This also validates that there are no challenges > 2
    enges > 2        int numNonZeroChallenges = countNonZeroChallenges(sigBytes, sigBytesOffset)
    if (numNonZeroChallenges < 0) {
        return -1
    }
    let inputShareSize: Int64 = numNonZeroChallenges * stateSizeBytes
    let bytesRequired: Int64 = challengesLength + saltSizeBytes +            numMPCRounds * (2 * seedSizeBytes + andSizeBytes + digestSizeBytes) + inputShareSize
    if (transform == TRANSFORM_UR)        {
            bytesRequired += UnruhGWithInputBytes * (numMPCRounds - numNonZeroChallenges) {
        ;
            bytesRequired += UnruhGWithoutInputBytes * numNonZeroChallenges
    }
    if (sigBytesLen != bytesRequired) {
        return -1
    }
    Array::copyOf(sigBytes,  challengesLength)
    sigBytesOffset += challengesLength
    Array::copyOf(sigBytes,  saltSizeBytes)
    sigBytesOffset += saltSizeBytes
    for (i in 0..numMPCRounds) {
        let challenge: Int64 = getChallenge(challengeBits, i)
        Array::copyOf(sigBytes,  digestSizeBytes)
        sigBytesOffset += digestSizeBytes
        if (transform == TRANSFORM_UR)            {
                int view3UnruhLength = (challenge == 0) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
                System.arraycopy(sigBytes, sigBytesOffset, proofs[i].view3UnruhG, 0, view3UnruhLength) {
            ;
                sigBytesOffset += view3UnruhLength
        }
        Array::copyOf(sigBytes,  andSizeBytes)
        sigBytesOffset += andSizeBytes
        Array::copyOf(sigBytes,  seedSizeBytes)
        sigBytesOffset += seedSizeBytes
        Array::copyOf(sigBytes,  seedSizeBytes)
        sigBytesOffset += seedSizeBytes
        if (challenge == 1 || challenge == 2)            {
                Pack.littleEndianToInt(sigBytes, sigBytesOffset, proofs[i].inputShare, 0, stateSizeBytes/4);
                if( stateSizeBits == 129)
                {
                    proofs[i].inputShare[stateSizeWords - 1] = sigBytes[sigBytesOffset + stateSizeBytes - 1] & 0xff;
                }

                sigBytesOffset += stateSizeBytes;

                if (!arePaddingBitsZero(proofs[i].inputShare, stateSizeBits)) {
            return -1;
                }
        }
    }
    return 0
    }

    public func countNonZeroChallenges(challengeBits: Array<Int8>, challengeBitsOffset: Int64): Int64 {
    // When the FS transform is used, the input share is included in the proof
         * only when the challenge is 1 or 2.  When deserializing, to compute the
         * number of bytes expected, we must check how many challenge values are 1
         * or 2. We also check that no challenges have the invalid value 3.
    lue 3. */        int count = 0
    let challenges3: Int64 = 0
    let i: Int64 = 0
    while (i + 16 <= numMPCRounds)        {
            int challenges = Pack.littleEndianToInt(challengeBits, challengeBitsOffset + (i >>> 2));
            challenges3 |= challenges & (challenges >>> 1);
            count += Integers.bitCount((challenges ^ (challenges >>> 1)) & 0x55555555) {
        i += 16
    }
    let remainingBits: Int64 = (numMPCRounds - i) * 2
    if (remainingBits > 0)        {
            int remainingBytes = (remainingBits + 7) / 8;
            int challenges = Pack.littleEndianToInt_Low(challengeBits, challengeBitsOffset + (i >>> 2), remainingBytes);
            challenges &= Utils.getTrailingBitsMask(remainingBits);
            challenges3 |= challenges & (challenges >>> 1);
            count += Integers.bitCount((challenges ^ (challenges >>> 1)) & 0x55555555) {
    }
    return (if((challenges3 & 0x55555555) == 0) { count } else { -1 })
    }

    public func picnic_read_public_key(ciphertext: Array<Int64>, plaintext: Array<Int64>, pk: Array<Int8>) {
    let ciphertextPos: Int64 = 1, plaintextPos = 1 + stateSizeBytes
    let fullWords: Int64 = stateSizeBytes / 4
    Pack.littleEndianToInt(pk, ciphertextPos, ciphertext, 0, fullWords)
    Pack.littleEndianToInt(pk, plaintextPos, plaintext, 0, fullWords)
    if (fullWords < stateSizeWords)        {
            int fullWordBytes = fullWords * 4, partialWordBytes = stateSizeBytes - fullWordBytes;
            ciphertext[fullWords] = Pack.littleEndianToInt_Low(pk, ciphertextPos + fullWordBytes, partialWordBytes);
            plaintext[fullWords] = Pack.littleEndianToInt_Low(pk, plaintextPos + fullWordBytes, partialWordBytes) {
    }
    }

    public func verify_picnic3(sig: Signature2, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>): Int64 {
    byte[][][] C = new byte[numMPCRounds][numMPCParties][digestSizeBytes]
    byte[][] Ch = new byte[numMPCRounds][digestSizeBytes]
    byte[][] Cv = new byte[numMPCRounds][digestSizeBytes]
    let msgs: Array<Msg> = Array<Msg>(numMPCRounds)
    let treeCv: Tree = Tree(this, numMPCRounds, digestSizeBytes)
    let challengeHash: Array<Int8> = Array<Int8>(MAX_DIGEST_SIZE)
    let seeds: Array<Tree> = Array<Tree>(numMPCRounds)
    let tapes: Array<Tape> = Array<Tape>(numMPCRounds)
    let iSeedsTree: Tree = Tree(this, numMPCRounds, seedSizeBytes)
    let ret: Int64 = iSeedsTree.reconstructSeeds(sig.challengeC, numOpenedRounds,                sig.iSeedInfo, sig.iSeedInfoLen, sig.salt, 0)
    if (ret != 0) {
        return -1
    }
    // Populate seeds with values from the signature
    gnature */        for (int t = 0; t < numMPCRounds; t++)        {
            if (!contains(sig.challengeC, numOpenedRounds, t))
            {
                /* Expand iSeed[t] to seeds for each parties, using a seed tree */
                seeds[t] = new Tree(this, numMPCParties, seedSizeBytes);
                seeds[t].generateSeeds(iSeedsTree.getLeaf(t), sig.salt, t);
            }
            else
            {
                /* We don't have the initial seed for the round, but instead a seed
                 * for each unopened party */
                seeds[t] = new Tree(this, numMPCParties, seedSizeBytes);
                int P_index = indexOf(sig.challengeC, numOpenedRounds, t);
                int[] hideList = new int[1];
                hideList[0] = sig.challengeP[P_index];
                ret = seeds[t].reconstructSeeds(hideList, 1,
                        sig.proofs[t].seedInfo, sig.proofs[t].seedInfoLen,
                        sig.salt, t);
                if (ret != 0)
                {
                    return -1;
                }
            }
        }

        /* Commit */
        int last = numMPCParties - 1;
        byte[] auxBits = new byte[MAX_AUX_BYTES];
        for (int t = 0; t < numMPCRounds; t++)
        {
            tapes[t] = new Tape(this);
            /* Compute random tapes for all parties.  One party for each repitition
             * challengeC will have a bogus seed; but we won't use that party's
             * random tape. */
            createRandomTapes(tapes[t], seeds[t].getLeaves(), seeds[t].getLeavesOffset(), sig.salt, t);



            if (!contains(sig.challengeC, numOpenedRounds, t))
            {
                /* We're given iSeed, have expanded the seeds, compute aux from scratch so we can comnpte Com[t] */
                tapes[t].computeAuxTape(null);
                for (int j = 0; j < last; j++)
                {
                    commit(C[t][j], seeds[t].getLeaf(j), null, sig.salt, t, j);
                }
                getAuxBits(auxBits, tapes[t]);
                commit(C[t][last], seeds[t].getLeaf(last), auxBits, sig.salt, t, last);
            }
            else
            {
                /* We're given all seeds and aux bits, except for the unopened
                 * party, we get their commitment */
                int unopened = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];


                for (int j = 0; j < last; j++)
                {
                    if (j != unopened)
                    {
                        commit(C[t][j], seeds[t].getLeaf(j), null, sig.salt, t, j);
                    }
                }
                if (last != unopened)
                {
                    commit(C[t][last], seeds[t].getLeaf(last), sig.proofs[t].aux, sig.salt, t, last);
                }

                Array::copyOf(sig.proofs[t].C,  digestSizeBytes);
            }

        }

        /* Commit to the commitments */
        for (int t = 0; t < numMPCRounds; t++)
        {
            commit_h(Ch[t], C[t]);
        }

        /* Commit to the views */
        int[] tmp_shares = new int[stateSizeBits];
        for (int t = 0; t < numMPCRounds; t++)
        {
            msgs[t] = new Msg(this);
            if (contains(sig.challengeC, numOpenedRounds, t))
            {
                /* 2. When t is in C, we have everything we need to re-compute the view, as an honest signer would.
                 * We simulate the MPC with one fewer party; the unopned party's values are all set to zero. */
                int unopened = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];

//                int tapeLengthBytes = 2 * andSizeBytes;
                if(unopened != last)
                {  // sig.proofs[t].aux is only set when P_t != N
                    tapes[t].setAuxBits(sig.proofs[t].aux);
                }
                Array::copyOf(sig.proofs[t].msgs,  andSizeBytes);

                tapes[t].tapes[unopened].fill((byte) 0);
                msgs[t].unopened = unopened;

                byte[] input_bytes = new byte[stateSizeWords * 4];
                Array::copyOf(sig.proofs[t].input,  sig.proofs[t].input.size);

                int[] temp = new int[stateSizeWords];
                Pack.littleEndianToInt(input_bytes, 0, temp, 0, stateSizeWords);

                int rv = simulateOnline(temp, tapes[t], tmp_shares, msgs[t], plaintext, pubKey);
                if (rv != 0)
                {
                    return -1;
                }
                commit_v(Cv[t], sig.proofs[t].input, msgs[t]);
            }
            else
            {
                Cv[t] = null;
            }
        }
    let missingLeavesSize: Int64 = numMPCRounds - numOpenedRounds
    let missingLeaves: Array<Int64> = getMissingLeavesList(sig.challengeC)
    ret = treeCv.addMerkleNodes(missingLeaves, missingLeavesSize, sig.cvInfo, sig.cvInfoLen)
    if (ret != 0) {
        return -1
    }
    ret = treeCv.verifyMerkleTree(Cv, sig.salt)
    if (ret != 0) {
        return -1
    }
    // Compute the challenge hash
    ge hash */        HCP(challengeHash, null, null, Ch, treeCv.nodes[0], sig.salt, pubKey, plaintext, message)
    // Compare to challenge from signature
    gnature */        if (!subarrayEquals(sig.challengeHash, challengeHash, digestSizeBytes))        {
            return -1;
        }
    return ret
    }

    public func deserializeSignature2(sig: Signature2, sigBytes: Array<Int8>, sigLen: Int64, sigBytesOffset: Int64): Int64 {
    // Read the challenge and salt
    d salt */        int bytesRequired = digestSizeBytes + saltSizeBytes
    if (sigBytes.size < bytesRequired) {
        return -1
    }
    Array::copyOf(sigBytes,  digestSizeBytes)
    sigBytesOffset += digestSizeBytes
    Array::copyOf(sigBytes,  saltSizeBytes)
    sigBytesOffset += saltSizeBytes
    expandChallengeHash(sig.challengeHash, sig.challengeC, sig.challengeP)
    // Add size of iSeeds tree data
    ee data */        Tree tree = new Tree(this, numMPCRounds, seedSizeBytes)
    sig.iSeedInfoLen = tree.revealSeedsSize(sig.challengeC, numOpenedRounds)
    bytesRequired += sig.iSeedInfoLen
    //        System.out.printf("iSeedInfoLen: %04x\n", sig.iSeedInfoLen);
    // Add the size of the Cv Merkle tree data
    ee data */        int missingLeavesSize = numMPCRounds - numOpenedRounds
    let missingLeaves: Array<Int64> = getMissingLeavesList(sig.challengeC)
    tree = new Tree(this, numMPCRounds, digestSizeBytes)
    sig.cvInfoLen = tree.openMerkleTreeSize(missingLeaves, missingLeavesSize)
    bytesRequired += sig.cvInfoLen
    // Compute the number of bytes required for the proofs
    proofs */        int[] hideList = new int[1]
    tree = new Tree(this, numMPCParties, seedSizeBytes)
    let seedInfoLen: Int64 = tree.revealSeedsSize(hideList, 1)
    for (t in 0..numMPCRounds) {
        if (contains(sig.challengeC, numOpenedRounds, t))            {
                int P_t = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];
                if (P_t != (numMPCParties - 1)) {
            bytesRequired += andSizeBytes;
                }
                bytesRequired += seedInfoLen;
                bytesRequired += stateSizeBytes;
                bytesRequired += andSizeBytes;
                bytesRequired += digestSizeBytes
        }
    }
    // Fail if the signature does not have the exact number of bytes we expect
    expect */        if (sigLen != bytesRequired)        {
            return -1;
        }
    sig.iSeedInfo = new byte[sig.iSeedInfoLen]
    Array::copyOf(sigBytes,  sig.iSeedInfoLen)
    sigBytesOffset += sig.iSeedInfoLen
    //        System.out.println("iSeedInfo: " + Hex.toHexString(sig.iSeedInfo));
    sig.cvInfo = new byte[sig.cvInfoLen]
    Array::copyOf(sigBytes,  sig.cvInfoLen)
    sigBytesOffset += sig.cvInfoLen
    // Read the proofs
    proofs */        for (int t = 0; t < numMPCRounds; t++)        {
            if (contains(sig.challengeC, numOpenedRounds, t))
            {
                sig.proofs[t] = new Signature2.Proof2(this);
                sig.proofs[t].seedInfoLen = seedInfoLen;
                sig.proofs[t].seedInfo = new byte[sig.proofs[t].seedInfoLen];
                Array::copyOf(sigBytes,  sig.proofs[t].seedInfoLen);
                sigBytesOffset += sig.proofs[t].seedInfoLen;

                int P_t = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];
                if (P_t != (numMPCParties - 1) )
                {
                    Array::copyOf(sigBytes,  andSizeBytes);
                    sigBytesOffset += andSizeBytes;
                    if (!arePaddingBitsZero(sig.proofs[t].aux, 3 * numRounds * numSboxes))
                    {
                        return -1;
                    }
                }
                Array::copyOf(sigBytes,  stateSizeBytes);
                sigBytesOffset +=stateSizeBytes;

                int msgsByteLength = andSizeBytes;
                Array::copyOf(sigBytes,  msgsByteLength);
                sigBytesOffset +=msgsByteLength;
                int msgsBitLength =  3 * numRounds * numSboxes;
                if (!arePaddingBitsZero(sig.proofs[t].msgs, msgsBitLength))
                {
                    return -1;
                }

                Array::copyOf(sigBytes,  digestSizeBytes);
                sigBytesOffset +=digestSizeBytes;
            }
        }
    return 0
    }

    public func arePaddingBitsZero(data: Array<Int8>, bitLength: Int64): Bool {
    let byteLength: Int64 = Utils.numBytes(bitLength)
    for (i in 0..byteLength * 8) {
        let bit_i: Int64 = Utils.getBit(data, i)
        if (bit_i != 0) {
            return false
        }
    }
    return true
    }

    public func crypto_sign(sm: Array<Int8>, m: Array<Int8>, sk: Array<Int8>) {
    let ret: Bool = picnic_sign(sk, m, sm)
    if (!ret) {
        return ; // throw error?
    }
    Array::copyOf(m,  m.size)
    }

    public func picnic_sign(sk: Array<Int8>, message: Array<Int8>, signature: Array<Int8>): Bool {
    let data: Array<Int64> = Array<Int64>(stateSizeWords)
    let ciphertext: Array<Int64> = Array<Int64>(stateSizeWords)
    let plaintext: Array<Int64> = Array<Int64>(stateSizeWords)
    let dataPos: Int64 = 1, ciphertextPos = 1 + stateSizeBytes, plaintextPos = 1 + 2 * stateSizeBytes
    let fullWords: Int64 = stateSizeBytes / 4
    Pack.littleEndianToInt(sk, dataPos, data, 0, fullWords)
    Pack.littleEndianToInt(sk, ciphertextPos, ciphertext, 0, fullWords)
    Pack.littleEndianToInt(sk, plaintextPos, plaintext, 0, fullWords)
    if (fullWords < stateSizeWords)        {
            int fullWordBytes = fullWords * 4, partialWordBytes = stateSizeBytes - fullWordBytes;
            data[fullWords] = Pack.littleEndianToInt_Low(sk, dataPos + fullWordBytes, partialWordBytes);
            ciphertext[fullWords] = Pack.littleEndianToInt_Low(sk, ciphertextPos + fullWordBytes, partialWordBytes);
            plaintext[fullWords] = Pack.littleEndianToInt_Low(sk, plaintextPos + fullWordBytes, partialWordBytes) {
    }
    if (!is_picnic3(parameters))        {
            Signature sig = new Signature (this);

            int ret = sign_picnic1(data, ciphertext, plaintext, message, sig);
            if (ret != 0)
            {
                return false;
            }

            int len = serializeSignature(sig, signature, message.size + 4);
            if (len < 0)
            {
                return false;
            }

            signatureLength = len;
            Pack.intToLittleEndian(len, signature, 0) {
        ;
            return true
    }
    else        {
            Signature2 sig = new Signature2(this);
            boolean ret = sign_picnic3(data, ciphertext, plaintext, message, sig);
            if (!ret)
            {
                return false;
            }

            int len = serializeSignature2(sig, signature, message.size + 4);
            if (len < 0)
            {
                return false;
            }

            signatureLength = len;
            Pack.intToLittleEndian(len, signature, 0);
            return true;
        }
    }

    public func serializeSignature2(sig: Signature2, sigBytes: Array<Int8>, sigOffset: Int64): Int64 {
    // Compute the number of bytes required for the signature
    nature */        int bytesRequired = digestSizeBytes + saltSizeBytes
    // challenge and salt
    bytesRequired += sig.iSeedInfoLen
    // Encode only iSeedInfo, the length will be recomputed by deserialize
    bytesRequired += sig.cvInfoLen
    for (t in 0..numMPCRounds) {
        // proofs
        if (contains(sig.challengeC, numOpenedRounds, t))            {
                int P_t = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];
                bytesRequired += sig.proofs[t].seedInfoLen;
                if (P_t != (numMPCParties - 1)) {
            bytesRequired += andSizeBytes;
                }
                bytesRequired += stateSizeBytes;
                bytesRequired += andSizeBytes;
                bytesRequired += digestSizeBytes
        }
    }
    if (sigBytes.size < bytesRequired) {
        return -1
    }
    let sigByteIndex: Int64 = sigOffset
    Array::copyOf(sig.challengeHash,  digestSizeBytes)
    sigByteIndex += digestSizeBytes
    Array::copyOf(sig.salt,  saltSizeBytes)
    sigByteIndex += saltSizeBytes
    Array::copyOf(sig.iSeedInfo,  sig.iSeedInfoLen)
    sigByteIndex += sig.iSeedInfoLen
    Array::copyOf(sig.cvInfo,  sig.cvInfoLen)
    sigByteIndex += sig.cvInfoLen
    // Write the proofs
    proofs */        for (int t = 0; t < numMPCRounds; t++)        {
            if (contains(sig.challengeC, numOpenedRounds, t))
            {
                Array::copyOf(sig.proofs[t].seedInfo,  sig.proofs[t].seedInfoLen);
                sigByteIndex += sig.proofs[t].seedInfoLen;

                int P_t = sig.challengeP[indexOf(sig.challengeC, numOpenedRounds, t)];

                if (P_t != (numMPCParties - 1) )
                {
                    Array::copyOf(sig.proofs[t].aux,  andSizeBytes);
                    sigByteIndex += andSizeBytes;
                }

                Array::copyOf(sig.proofs[t].input,  stateSizeBytes);
                sigByteIndex += stateSizeBytes;

                Array::copyOf(sig.proofs[t].msgs,  andSizeBytes);
                sigByteIndex += andSizeBytes;

                Array::copyOf(sig.proofs[t].C,  digestSizeBytes);
                sigByteIndex += digestSizeBytes;
            }
        }
    return sigByteIndex - sigOffset
    }

    public func sign_picnic1(privateKey: Array<Int64>, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>, sig: Signature): Int64 {
    var status: Bool
    // Allocate views and commitments for all parallel iterations
    rations */        View[][] views = new View[numMPCRounds][3]
    byte[][][] as = new byte[numMPCRounds][numMPCParties][digestSizeBytes]
    byte[][][] gs = new byte[numMPCRounds][3][UnruhGWithInputBytes]
    // Compute seeds for all parallel iterations
    rations */        byte[] seeds = computeSeeds(privateKey, pubKey, plaintext, message)
    let seedLen: Int64 = numMPCParties * seedSizeBytes
    Array::copyOf(seeds,  saltSizeBytes)
    //Allocate a random tape (re-used per parallel iteration), and a temporary buffer
    ry buffer        Tape tape = new Tape(this)
    let tmp: Array<Int8> = Array<Int8>(max(9 * stateSizeBytes, stateSizeBytes + andSizeBytes))
    for (k in 0..numMPCRounds) {
        views[k][0] = new View(this)
        views[k][1] = new View(this)
        views[k][2] = new View(this)
        // for first two players get all tape INCLUDING INPUT SHARE from seed
        RE from seed            for (int j = 0; j < 2; j++)            {
                status = createRandomTape(seeds,(seedLen)*k + j*seedSizeBytes,
                        sig.salt, k, j, tmp, stateSizeBytes + andSizeBytes);
                if (!status) 
                {
                    return -1;
                }

                int[] inputShare = views[k][j].inputShare;
                Pack.littleEndianToInt(tmp, 0, inputShare);
                Utils.zeroTrailingBits(inputShare, stateSizeBits);
                
                Array::copyOf(tmp,  andSizeBytes);
            }
        // Now set third party's wires. The random bits are from the seed, the input is
        // the XOR of other two inputs and the private key
        the input is private key            status = createRandomTape(seeds, (seedLen)*k + 2*seedSizeBytes,                    sig.salt, k, 2, tape.tapes[2], andSizeBytes)
        if (!status) {
            return -1
        }
        xor_three(views[k][2].inputShare, privateKey, views[k][0].inputShare, views[k][1].inputShare)
        tape.pos = 0
        let tmp_int: Array<Int64> = Pack.littleEndianToInt(tmp, 0, tmp.size/4)
        mpc_LowMC(tape, views[k], plaintext, tmp_int)
        Pack.intToLittleEndian(tmp_int, tmp, 0)
        let temp: Array<Int64> = Array<Int64>(LOWMC_MAX_WORDS)
        xor_three(temp, views[k][0].outputShare, views[k][1].outputShare, views[k][2].outputShare)
        if (!subarrayEquals(temp, pubKey, stateSizeWords)) {
            return -1
        }
        //Committing
        //Committing
        Commit(seeds, ((seedLen) * k) + 0 * seedSizeBytes, views[k][0], as[k][0])
        Commit(seeds, ((seedLen) * k) + 1 * seedSizeBytes, views[k][1], as[k][1])
        Commit(seeds, ((seedLen) * k) + 2 * seedSizeBytes, views[k][2], as[k][2])
        if (transform == TRANSFORM_UR)            {
                G(0, seeds, ((seedLen) * k) + 0 * seedSizeBytes, views[k][0], gs[k][0]);
                G(1, seeds, ((seedLen) * k) + 1 * seedSizeBytes, views[k][1], gs[k][1]);
                G(2, seeds, ((seedLen) * k) + 2 * seedSizeBytes, views[k][2], gs[k][2]) {
        }
        }

        //Generating challenges

        H3(pubKey, plaintext, views, as, sig.challengeBits, sig.salt, message, gs);

        //Packing Z
        for (int i = 0; i < numMPCRounds; i++)
        {            Signature.Proof proof = sig.proofs[i]
        (if(prove(proof, getChallenge(sig.challengeBits, i), seeds, ((seedLen) * i),                    views[i], as[i], (transform != TRANSFORM_UR)) { null } else { gs[i]) })
        //todo check if
        }

        return 0
    }
    }

    public func H3(circuitOutput: Array<Int64>, plaintext: Array<Int64>, views: Array<Array<View>>, as: Array<Array<Array<Int8>>>, challengeBits: Array<Int8>, salt: Array<Int8>, message: Array<Int8>, gs: Array<Array<Array<Int8>>>) {
    digest.update((byte) 1)
    let tmp: Array<Int8> = Array<Int8>(stateSizeWords * 4)
    // Hash the output share from each view
    from each view */        for (int i = 0; i < numMPCRounds; i++)         {
            for (int j = 0; j < 3; j++) 
            {
                Pack.intToLittleEndian(views[i][j].outputShare, tmp, 0);
                digest.update(tmp, 0, stateSizeBytes);
            }
        }
    implH3(circuitOutput, plaintext, as, challengeBits, salt, message, gs)
    }

    public func implH3(circuitOutput: Array<Int64>, plaintext: Array<Int64>, as: Array<Array<Array<Int8>>>, challengeBits: Array<Int8>, salt: Array<Int8>, message: Array<Int8>, gs: Array<Array<Array<Int8>>>) {
    let hash: Array<Int8> = Array<Int8>(digestSizeBytes)
    // Depending on the number of rounds, we might not set part of the last
         * byte, make sure it's always zero.
    s zero. */        challengeBits[Utils.numBytes(numMPCRounds * 2) - 1] = 0
    // Hash all the commitments C
    ments C */        for (int i = 0; i < numMPCRounds; i++)         {
            for (int j = 0; j < 3; j++) 
            {
                digest.update(as[i][j], 0, digestSizeBytes);
            }
        }
    // Hash all the commitments G
    ments G */        if (transform == TRANSFORM_UR)        {
            for (int i = 0; i < numMPCRounds; i++)
            {
                for (int j = 0; j < 3; j++) 
                {
                    int view3UnruhLength = (j == 2) ? UnruhGWithInputBytes : UnruhGWithoutInputBytes;
                    digest.update(gs[i][j], 0, view3UnruhLength);
                }
            }
        }
    // Hash the public key
    lic key */        digest.update(Pack.intToLittleEndian(circuitOutput), 0, stateSizeBytes)
    digest.update(Pack.intToLittleEndian(plaintext), 0, stateSizeBytes)
    // Hash the salt & message
    message */        digest.update(salt, 0, saltSizeBytes)
    digest.update(message, 0, message.size)
    digest.doFinal(hash, 0, digestSizeBytes)
    // Convert hash to a packed string of values in {0,1,2}
    {0,1,2}
    // int round = 0;
    let isNotDone: Bool = true
    while (isNotDone)        {
            for (int i = 0; i < digestSizeBytes; i++)
            {
                int one_byte = hash[i];
                /* iterate over each pair of bits in the byte */
                for (int j = 0; j < 8; j += 2) 
                {
                    int bitPair = ((one_byte >>> (6 - j)) & 0x03);
                    if (bitPair < 3) 
                    {
                        setChallenge(challengeBits, round, bitPair);
                        round++;
                        if (round == numMPCRounds) 
                        {
                            isNotDone = false;
                            break;
                        }
                    }
                }
                if(!isNotDone)
                {
                    break;
                }
            }
            if(!isNotDone)
            {
                break;
            }
            /* We need more bits; hash set hash = H_1(hash) */
            digest.update((byte) 1);
            digest.update(hash, 0, digestSizeBytes);
            digest.doFinal(hash, 0, digestSizeBytes) {
    }
    }

    public func setChallenge(challenge: Array<Int8>, round: Int64, trit: Int64) {
    // challenge must have length numBytes(numMPCRounds*2)
         * 0 <= index < numMPCRounds
         * trit must be in {0,1,2}
    0,1,2} */
        Utils.setBit(challenge, 2 * round, (byte) (trit & 1));
        Utils.setBit(challenge, 2 * round + 1, (byte)((trit >>> 1) & 1))
    }

    public func G(viewNumber: Int64, seed: Array<Int8>, seedOffset: Int64, view: View, output: Array<Int8>) {
    let outputBytes: Int64 = seedSizeBytes + andSizeBytes
    // Hash the seed with H_5, store digest in output
    output */        digest.update((byte) 5)
    digest.update(seed, seedOffset, seedSizeBytes)
    digest.doFinal(output, 0, digestSizeBytes)
    // Hash H_5(seed), the view, and the length
    length */        digest.update(output, 0, digestSizeBytes)
    if (viewNumber == 2)        {
            digest.update(Pack.intToLittleEndian(view.inputShare), 0, stateSizeBytes) {
        ;
            outputBytes += stateSizeBytes
    }
    digest.update(view.communicatedBits, 0, andSizeBytes)
    digest.update(Pack.intToLittleEndian(outputBytes), 0, 2)
    digest.doFinal(output, 0, outputBytes)
    }

    public func mpc_LowMC(tapes: Tape, views: Array<View>, plaintext: Array<Int64>, slab: Array<Int64>) {
    slab.fill(0, slab.size, 0)
    mpc_xor_constant(slab, 3*stateSizeWords, plaintext, 0, stateSizeWords)
    let current: KMatricesWithPointer = lowmcConstants.KMatrix(this, 0)
    for (player in 0..3) {
        matrix_mul_offset(slab, player  * stateSizeWords, views[player].inputShare, 0,                    current.getData(), current.getMatrixPointer())
    }
    mpc_xor(slab, slab, 3)
    for (r in 0..= numRounds) {
        current = lowmcConstants.KMatrix(this, r)
        for (player in 0..3) {
            matrix_mul_offset(slab, player  * stateSizeWords,                        views[player].inputShare, 0,                        current.getData(), current.getMatrixPointer())
        }
        mpc_substitution(slab, tapes, views)
        current = lowmcConstants.LMatrix(this, r - 1)
        mpc_matrix_mul(slab, 3*stateSizeWords,                           slab, 3*stateSizeWords,                           current.getData(), current.getMatrixPointer(), 3)
        current = lowmcConstants.RConstant(this, r - 1)
        mpc_xor_constant(slab, 3*stateSizeWords,                             current.getData(), current.getMatrixPointer(), stateSizeWords)
        mpc_xor(slab, slab, 3)
    }
    for (i in 0..3) {
        Array::copyOf(slab,  stateSizeWords)
    }
    }

    public func Commit(seed: Array<Int8>, seedOffset: Int64, view: View, hash: Array<Int8>) {
    // Hash the seed, store result in `hash`
    `hash` */        digest.update((byte)4)
    digest.update(seed, seedOffset, seedSizeBytes)
    digest.doFinal(hash, 0, digestSizeBytes)
    // Compute H_0(H_4(seed), view)
    , view) */        digest.update((byte) 0);        digest.update(hash, 0, digestSizeBytes);        digest.update(Pack.intToLittleEndian(view.inputShare), 0, stateSizeBytes);        digest.update(view.communicatedBits, 0, andSizeBytes);        digest.update(Pack.intToLittleEndian(view.outputShare), 0, stateSizeBytes);        digest.doFinal(hash, 0, digestSizeBytes)
    }

    public func mpc_substitution(state: Array<Int64>, rand: Tape, views: Array<View>) {
    let a: Array<Int64> = Array<Int64>(3)
    let b: Array<Int64> = Array<Int64>(3)
    let c: Array<Int64> = Array<Int64>(3)
    let ab: Array<Int64> = Array<Int64>(3)
    let bc: Array<Int64> = Array<Int64>(3)
    let ca: Array<Int64> = Array<Int64>(3)
    var stateOffset: Int64
    for (i in 0..numSboxes * 3) {
        for (j in 0..3) {
            stateOffset = ((3+j) * stateSizeWords) * 32
            a[j] = Utils.getBitFromWordArray(state, stateOffset + i + 2)
            b[j] = Utils.getBitFromWordArray(state, stateOffset + i + 1)
            c[j] = Utils.getBitFromWordArray(state, stateOffset + i)
        }
        mpc_AND(a, b, ab, rand, views)
        mpc_AND(b, c, bc, rand, views)
        mpc_AND(c, a, ca, rand, views)
        for (j in 0..3) {
            stateOffset = ((3+j) * stateSizeWords) * 32
            Utils.setBitInWordArray(state, stateOffset + i + 2, a[j] ^ (bc[j]))
            Utils.setBitInWordArray(state, stateOffset + i + 1, a[j] ^ b[j] ^ (ca[j]))
            Utils.setBitInWordArray(state, stateOffset + i, a[j] ^ b[j] ^ c[j] ^ (ab[j]))
        }
    }
    }

    public func mpc_AND(in1: Array<Int64>, in2: Array<Int64>, out: Array<Int64>, rand: Tape, views: Array<View>) {
    let r0: Int64 = Utils.getBit(rand.tapes[0], rand.pos)
    let r1: Int64 = Utils.getBit(rand.tapes[1], rand.pos)
    let r2: Int64 = Utils.getBit(rand.tapes[2], rand.pos)
    out[0] = (in1[0] & in2[1]) ^ (in1[1] & in2[0]) ^ (in1[0] & in2[0]) ^ r0 ^ r1
    out[1] = (in1[1] & in2[2]) ^ (in1[2] & in2[1]) ^ (in1[1] & in2[1]) ^ r1 ^ r2
    out[2] = (in1[2] & in2[0]) ^ (in1[0] & in2[2]) ^ (in1[2] & in2[2]) ^ r2 ^ r0
    Utils.setBit(views[0].communicatedBits, rand.pos, (byte)out[0])
    Utils.setBit(views[1].communicatedBits, rand.pos, (byte)out[1])
    Utils.setBit(views[2].communicatedBits, rand.pos, (byte)out[2])
    rand.pos++
    }

    public func mpc_xor(state: Array<Int64>, in: Array<Int64>, players: Int64) {
    for (i in 0..count) {
        state[players * stateSizeWords + i] ^= in[i]
    }
    }

    public func mpc_matrix_mul(output: Array<Int64>, outputOffset: Int64, state: Array<Int64>, stateOffset: Int64, matrix: Array<Int64>, matrixOffset: Int64, players: Int64) {
    for (player in 0..players) {
        matrix_mul_offset(output, outputOffset + player * stateSizeWords,                             state, stateOffset + player * stateSizeWords,                             matrix, matrixOffset)
    }
    }

    public func mpc_xor_constant(state: Array<Int64>, stateOffset: Int64, in: Array<Int64>, inOffset: Int64, len: Int64) {
    for (i in 0..len) {
        state[i + stateOffset] ^= in[i + inOffset]
    }
    }

    public func createRandomTape(seed: Array<Int8>, seedOffset: Int64, salt: Array<Int8>, roundNumber: Int64, playerNumber: Int64, tape: Array<Int8>, tapeLen: Int64): Bool {
    if (tapeLen < digestSizeBytes) {
        return false
    }
    // Hash the seed and a constant, store the result in tape.
    n tape. */        digest.update((byte) 2)
    digest.update(seed, seedOffset, seedSizeBytes)
    digest.doFinal(tape, 0, digestSizeBytes)
    //        System.out.println("tape: " + Hex.toHexString(tape));
    // Expand the hashed seed, salt, round and player indices, and output
         * length to create the tape.
    e tape. */        digest.update(tape, 0, digestSizeBytes)
    // Hash the hashed seed
    digest.update(salt, 0, saltSizeBytes)
    digest.update(Pack.intToLittleEndian(roundNumber), 0, 2)
    digest.update(Pack.intToLittleEndian(playerNumber), 0, 2)
    digest.update(Pack.intToLittleEndian(tapeLen), 0, 2)
    digest.doFinal(tape, 0, tapeLen)
    return true
    }

    public func computeSeeds(privateKey: Array<Int64>, publicKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>): Array<Int8> {
    let allSeeds: Array<Int8> = Array<Int8>(seedSizeBytes * (numMPCParties * numMPCRounds) + saltSizeBytes)
    let temp: Array<Int8> = Array<Int8>(PICNIC_MAX_LOWMC_BLOCK_SIZE)
    updateDigest(privateKey, temp)
    digest.update(message, 0, message.size)
    updateDigest(publicKey, temp)
    updateDigest(plaintext, temp)
    digest.update(Pack.intToLittleEndian(stateSizeBits), 0, 2)
    // Derive the N*T seeds + 1 salt
    + 1 salt        digest.doFinal(allSeeds, 0, seedSizeBytes * (numMPCParties * numMPCRounds) + saltSizeBytes)
    return allSeeds
    }

    public func sign_picnic3(privateKey: Array<Int64>, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>, sig: Signature2): Bool {
    let saltAndRoot: Array<Int8> = Array<Int8>(saltSizeBytes + seedSizeBytes)
    computeSaltAndRootSeed(saltAndRoot, privateKey, pubKey, plaintext, message)
    let root: Array<Int8> = Arrays.copyOfRange(saltAndRoot, saltSizeBytes, saltAndRoot.size)
    sig.salt = Arrays.copyOfRange(saltAndRoot, 0, saltSizeBytes)
    let iSeedsTree: Tree = Tree(this, numMPCRounds, seedSizeBytes)
    iSeedsTree.generateSeeds(root, sig.salt, 0)
    byte[][] iSeeds = iSeedsTree.getLeaves()
    let iSeedsOffset: Int64 = iSeedsTree.getLeavesOffset()
    let tapes: Array<Tape> = Array<Tape>(numMPCRounds)
    let seeds: Array<Tree> = Array<Tree>(numMPCRounds)
    for (t in 0..numMPCRounds) {
        tapes[t] = new Tape(this)
        seeds[t] = new Tree(this, numMPCParties, seedSizeBytes)
        seeds[t].generateSeeds(iSeeds[t + iSeedsOffset], sig.salt, t)
        createRandomTapes(tapes[t], seeds[t].getLeaves(), seeds[t].getLeavesOffset(), sig.salt, t)
    }
    byte[][] inputs = new byte[numMPCRounds][stateSizeWords * 4]
    let auxBits: Array<Int8> = Array<Int8>(MAX_AUX_BYTES)
    for (t in 0..numMPCRounds) {
        tapes[t].computeAuxTape(inputs[t])
    }
    // Commit to seeds and aux bits
    ux bits */        byte[][][] C = new byte[numMPCRounds][numMPCParties][digestSizeBytes]
    for (t in 0..numMPCRounds) {
        for (j in 0..numMPCParties - 1) {
            commit(C[t][j], seeds[t].getLeaf(j), null, sig.salt, t, j)
        }
        let last: Int64 = numMPCParties - 1
        getAuxBits(auxBits, tapes[t])
        commit(C[t][last], seeds[t].getLeaf(last), auxBits, sig.salt, t, last)
    }
    // Simulate the online phase of the MPC
    the MPC */        Msg[] msgs = new Msg[numMPCRounds]
    let tmp_shares: Array<Int64> = Array<Int64>(stateSizeBits)
    for (t in 0..numMPCRounds) {
        msgs[t] = new Msg(this)
        let maskedKey: Array<Int64> = Pack.littleEndianToInt(inputs[t], 0, stateSizeWords)
        xor_array(maskedKey, maskedKey, privateKey, 0)
        let rv: Int64 = simulateOnline(maskedKey, tapes[t], tmp_shares, msgs[t], plaintext, pubKey)
        if (rv != 0) {
            return false
        }
        Pack.intToLittleEndian(maskedKey, inputs[t], 0)
    }
    // Commit to the commitments and views
    d views */        byte[][] Ch = new byte[numMPCRounds][digestSizeBytes]
    byte[][] Cv = new byte[numMPCRounds][digestSizeBytes]
    for (t in 0..numMPCRounds) {
        commit_h(Ch[t], C[t])
        commit_v(Cv[t], inputs[t], msgs[t])
    }
    // Create a Merkle tree with Cv as the leaves
    leaves */        Tree treeCv = new Tree(this, numMPCRounds, digestSizeBytes)
    treeCv.buildMerkleTree(Cv, sig.salt)
    // Compute the challenge; two lists of integers
    ntegers */        sig.challengeC = new int[numOpenedRounds]
    sig.challengeP = new int[numOpenedRounds]
    sig.challengeHash = new byte[digestSizeBytes]
    HCP(sig.challengeHash, sig.challengeC, sig.challengeP, Ch, treeCv.nodes[0], sig.salt, pubKey, plaintext, message)
    // Send information required for checking commitments with Merkle tree.
         * The commitments the verifier will be missing are those not in challengeC.
    lengeC. */        int missingLeavesSize = numMPCRounds - numOpenedRounds
    let missingLeaves: Array<Int64> = getMissingLeavesList(sig.challengeC)
    let cvInfoLen: Array<Int64> = Array<Int64>(1)
    sig.cvInfo = treeCv.openMerkleTree(missingLeaves, missingLeavesSize, cvInfoLen)
    sig.cvInfoLen = cvInfoLen[0]
    // Reveal iSeeds for unopned rounds, those in {0..T-1} \ ChallengeC.
    lengeC. */        sig.iSeedInfo = new byte[numMPCRounds * seedSizeBytes]
    sig.iSeedInfoLen = iSeedsTree.revealSeeds(sig.challengeC, numOpenedRounds,                sig.iSeedInfo, numMPCRounds * seedSizeBytes)
    // Assemble the proof
    he proof */        sig.proofs = new Signature2.Proof2[numMPCRounds]
    for (t in 0..numMPCRounds) {
        if (contains(sig.challengeC, numOpenedRounds, t))            {
                sig.proofs[t] = new Signature2.Proof2(this);
                int P_index = indexOf(sig.challengeC, numOpenedRounds, t);

                int[] hideList = new int[1];
                hideList[0] = sig.challengeP[P_index];
                sig.proofs[t].seedInfo = new byte[numMPCParties * seedSizeBytes];
                sig.proofs[t].seedInfoLen = seeds[t].revealSeeds(hideList, 1, sig.proofs[t].seedInfo, numMPCParties * seedSizeBytes);

                int last = numMPCParties - 1;
                if (sig.challengeP[P_index] != last)
                {
                    getAuxBits(sig.proofs[t].aux, tapes[t]);
                }

                Array::copyOf(inputs[t],  stateSizeBytes);
                Array::copyOf(msgs[t].msgs[sig.challengeP[P_index]],  andSizeBytes);
                System.arraycopy(C[t][sig.challengeP[P_index]], 0, sig.proofs[t].C, 0, digestSizeBytes) {
        }
    }
    return true
    }

    public func getMissingLeavesList(challengeC: Array<Int64>): Array<Int64> {
    let missingLeavesSize: Int64 = numMPCRounds - numOpenedRounds
    let missingLeaves: Array<Int64> = Array<Int64>(missingLeavesSize)
    let pos: Int64 = 0
    for (i in 0..numMPCRounds) {
        if (!contains(challengeC, numOpenedRounds, i)) {
            missingLeaves[pos] = i;
                pos++
        }
    }
    return missingLeaves
    }

    public func HCP(challengeHash: Array<Int8>, challengeC: Array<Int64>, challengeP: Array<Int64>, Ch: Array<Array<Int8>>, hCv: Array<Int8>, salt: Array<Int8>, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>) {
    //        assert(numOpenedRounds < numMPCRounds);
    for (t in 0..numMPCRounds) {
        digest.update(Ch[t], 0, digestSizeBytes)
    }
    let temp: Array<Int8> = Array<Int8>(PICNIC_MAX_LOWMC_BLOCK_SIZE)
    digest.update(hCv, 0,  digestSizeBytes)
    digest.update(salt, 0, saltSizeBytes)
    updateDigest(pubKey, temp)
    updateDigest(plaintext, temp)
    digest.update(message, 0, message.size)
    digest.doFinal(challengeHash, 0, digestSizeBytes)
    if ((challengeC != null) && (challengeP != null))        {
            expandChallengeHash(challengeHash, challengeC, challengeP) {
    }
    }

    public func expandChallengeHash(challengeHash: Array<Int8>, challengeC: Array<Int64>, challengeP: Array<Int64>) {
    // Populate C
    pulate C        int bitsPerChunkC = Utils.ceil_log2(numMPCRounds)
    let bitsPerChunkP: Int64 = Utils.ceil_log2(numMPCParties)
    let chunks: Array<Int64> = Array<Int64>(digestSizeBytes * 8 / min(bitsPerChunkC, bitsPerChunkP))
    let h: Array<Int8> = Array<Int8>(MAX_DIGEST_SIZE)
    Array::copyOf(challengeHash,  digestSizeBytes)
    let countC: Int64 = 0
    while (countC < numOpenedRounds)        {
            int numChunks = bitsToChunks(bitsPerChunkC, h, digestSizeBytes, chunks);
            for (int i = 0; i < numChunks; i++)
            {
                if (chunks[i] < numMPCRounds)
                {
                    countC = appendUnique(challengeC, chunks[i], countC);
                }
                if (countC == numOpenedRounds)
                {
                    break;
                }
            }

            digest.update((byte) 1);
            digest.update(h, 0, digestSizeBytes);
            digest.doFinal(h, 0, digestSizeBytes) {
    }
    // Note that we always compute h = H(h) after setting C
    setting C        int countP = 0
    while (countP < numOpenedRounds)        {
            int numChunks = bitsToChunks(bitsPerChunkP, h, digestSizeBytes, chunks);
            for (int i = 0; i < numChunks; i++)
            {
                if (chunks[i] < numMPCParties)
                {
                    challengeP[countP] = chunks[i];
                    countP++;
                }
                if (countP == numOpenedRounds)
                {
                    break;
                }
            }

            digest.update((byte) 1);
            digest.update(h, 0, digestSizeBytes);
            digest.doFinal(h, 0, digestSizeBytes) {
    }
    }

    public func commit_h(digest_arr: Array<Int8>, C: Array<Array<Int8>>) {
    for (i in 0..numMPCParties) {
        digest.update(C[i], 0, digestSizeBytes)
    }
    digest.doFinal(digest_arr, 0, digestSizeBytes)
    }

    public func commit_v(digest_arr: Array<Int8>, input: Array<Int8>, msg: Msg) {
    digest.update(input, 0, stateSizeBytes)
    for (i in 0..numMPCParties) {
        let msgs_size: Int64 = Utils.numBytes(msg.pos)
        digest.update(msg.msgs[i], 0, msgs_size)
    }
    digest.doFinal(digest_arr, 0, digestSizeBytes)
    }

    public func simulateOnline(maskedKey: Array<Int64>, tape: Tape, tmp_shares: Array<Int64>, msg: Msg, plaintext: Array<Int64>, pubKey: Array<Int64>): Int64 {
    let ret: Int64 = 0
    let roundKey: Array<Int64> = Array<Int64>(LOWMC_MAX_WORDS)
    let state: Array<Int64> = Array<Int64>(LOWMC_MAX_WORDS)
    let current: KMatricesWithPointer = lowmcConstants.KMatrix(this,0)
    matrix_mul(roundKey, maskedKey, current.getData(), current.getMatrixPointer())
    // roundKey = maskedKey * KMatrix[0]
    xor_array(state, roundKey, plaintext, 0)
    // state = plaintext + roundKey
    for (r in 0..= numRounds) {
        tapesToWords(tmp_shares, tape)
        mpc_sbox(state, tmp_shares, tape, msg)
        current = lowmcConstants.LMatrix(this, r - 1)
        matrix_mul(state, state, current.getData(), current.getMatrixPointer())
        // state = state * LMatrix (r-1)
        current = lowmcConstants.RConstant(this,r - 1)
        xor_array(state, state, current.getData(), current.getMatrixPointer())
        // state += RConstant
        current = lowmcConstants.KMatrix(this, r)
        matrix_mul(roundKey, maskedKey, current.getData(), current.getMatrixPointer())
        xor_array(state, roundKey, state, 0)
        // state += roundKey
    }
    if (!(subarrayEquals(state, pubKey, stateSizeWords))) {
        ret = -1
    }
    return ret
    }

    public func createRandomTapes(tape: Tape, seeds: Array<Array<Int8>>, seedsOffset: Int64, salt: Array<Int8>, t: Int64) {
    let tapeSizeBytes: Int64 = 2 * andSizeBytes
    for (i in 0..numMPCParties) {
        digest.update(seeds[i + seedsOffset], 0, seedSizeBytes)
        digest.update(salt, 0, saltSizeBytes)
        digest.update(Pack.intToLittleEndian(t), 0, 2)
        digest.update(Pack.intToLittleEndian(i), 0, 2)
        digest.doFinal(tape.tapes[i], 0, tapeSizeBytes)
    }
    }

    static public func subarrayEquals(a: Array<Int8>, b: Array<Int8>, length: Int64): Bool {
    if (a.size < length || b.size < length) {
        return false
    }
    for (i in 0..length) {
        if (a[i] != b[i]) {
            return false
        }
    }
    return true
    }

    public func wordToMsgs(w: Int64, msg: Msg) {
    for (i in 0..numMPCParties) {
        let w_i: Int64 = Utils.getBit(w, i)
        Utils.setBit(msg.msgs[i], msg.pos, (byte)w_i)
    }
    msg.pos++
    }

    public func mpc_sbox(state: Array<Int64>, state_masks: Array<Int64>, tape: Tape, msg: Msg) {
    for (i in 0..numSboxes * 3) {
        let a: Int64 = Utils.getBitFromWordArray(state, i + 2)
        let mask_a: Int64 = state_masks[i + 2]
        let b: Int64 = Utils.getBitFromWordArray(state, i + 1)
        let mask_b: Int64 = state_masks[i + 1]
        let c: Int64 = Utils.getBitFromWordArray(state, i)
        let mask_c: Int64 = state_masks[i]
        let ab: Int64 = mpc_AND(a, b, mask_a, mask_b, tape, msg)
        let bc: Int64 = mpc_AND(b, c, mask_b, mask_c, tape, msg)
        let ca: Int64 = mpc_AND(c, a, mask_c, mask_a, tape, msg)
        let d: Int64 = a ^ bc
        let e: Int64 = a ^ b ^ ca
        let f: Int64 = a ^ b ^ c ^ ab
        Utils.setBitInWordArray(state, i + 2, d)
        Utils.setBitInWordArray(state, i + 1, e)
        Utils.setBitInWordArray(state, i, f)
    }
    }

    public func aux_mpc_sbox(in: Array<Int64>, out: Array<Int64>, tape: Tape) {
    for (i in 0..numSboxes * 3) {
        let a: Int64 = Utils.getBitFromWordArray(in, i + 2)
        let b: Int64 = Utils.getBitFromWordArray(in, i + 1)
        let c: Int64 = Utils.getBitFromWordArray(in, i)
        let d: Int64 = Utils.getBitFromWordArray(out, i + 2)
        let e: Int64 = Utils.getBitFromWordArray(out, i + 1)
        let f: Int64 = Utils.getBitFromWordArray(out, i)
        let fresh_output_mask_ab: Int64 = f ^ a ^ b ^ c
        let fresh_output_mask_bc: Int64 = d ^ a
        let fresh_output_mask_ca: Int64 = e ^ a ^ b
        aux_mpc_AND(a, b, fresh_output_mask_ab, tape)
        aux_mpc_AND(b, c, fresh_output_mask_bc, tape)
        aux_mpc_AND(c, a, fresh_output_mask_ca, tape)
    }
    }

    public func aux_mpc_AND(mask_a: Int64, mask_b: Int64, fresh_output_mask: Int64, tape: Tape) {
    let lastParty: Int64 = numMPCParties - 1
    let and_helper: Int64 = tape.tapesToWord()
    and_helper = Utils.parity16(and_helper) ^ Utils.getBit(tape.tapes[lastParty],tape.pos - 1)
    let aux_bit: Int64 = (mask_a & mask_b) ^ and_helper ^ fresh_output_mask
    Utils.setBit(tape.tapes[lastParty], tape.pos - 1, (byte) (aux_bit & 0xff))
    }

    public func contains(list: Array<Int64>, len: Int64, value: Int64): Bool {
    for (i in 0..len) {
        if (list[i] == value) {
            return true
        }
    }
    return false
    }

    public func tapesToWords(shares: Array<Int64>, tape: Tape) {
    for (w in 0..stateSizeBits) {
        shares[w] = tape.tapesToWord()
    }
    }

    public func getAuxBits(output: Array<Int8>, tape: Tape) {
    let lastTape: Array<Int8> = tape.tapes[numMPCParties - 1]
    let n: Int64 = stateSizeBits, pos = 0, tapePos = 0
    for (j in 0..numRounds) {
        tapePos += n
        for (i in 0..n) {
            Utils.setBit(output, pos++, Utils.getBit(lastTape, tapePos++))
        }
    }
    }

    public func commit(digest_arr: Array<Int8>, seed: Array<Int8>, aux: Array<Int8>, salt: Array<Int8>, t: Int64, j: Int64) {
    // Compute C[t][j];  as digest = H(seed||[aux]) aux is optional
    tional */        digest.update(seed, 0, seedSizeBytes)
    if (aux != null)        {
            digest.update(aux, 0, andSizeBytes) {
    }
    digest.update(salt, 0, saltSizeBytes)
    digest.update(Pack.intToLittleEndian(t), 0, 2)
    digest.update(Pack.intToLittleEndian(j), 0, 2)
    digest.doFinal(digest_arr, 0, digestSizeBytes)
    }

    public func computeSaltAndRootSeed(saltAndRoot: Array<Int8>, privateKey: Array<Int64>, pubKey: Array<Int64>, plaintext: Array<Int64>, message: Array<Int8>) {
    let temp: Array<Int8> = Array<Int8>(PICNIC_MAX_LOWMC_BLOCK_SIZE)
    // init done in constructor
    nstructor        updateDigest(privateKey, temp)
    digest.update(message, 0, message.size)
    updateDigest(pubKey, temp)
    updateDigest(plaintext, temp)
    Pack.shortToLittleEndian((short)stateSizeBits, temp, 0)
    digest.update(temp, 0, 2)
    digest.doFinal(saltAndRoot, 0, saltAndRoot.size)
    }

    public func updateDigest(block: Array<Int64>, temp: Array<Int8>) {
    Pack.intToLittleEndian(block, temp, 0)
    digest.update(temp, 0, stateSizeBytes)
    }

    public func crypto_sign_keypair(pk: Array<Int8>, sk: Array<Int8>, random: SecureRandom) {
    // set array sizes
    ay sizes        byte[] plaintext_bytes = new byte[stateSizeWords * 4]
    let ciphertext_bytes: Array<Int8> = Array<Int8>(stateSizeWords * 4)
    let data_bytes: Array<Int8> = Array<Int8>(stateSizeWords * 4)
    picnic_keygen(plaintext_bytes, ciphertext_bytes, data_bytes, random)
    picnic_write_public_key(ciphertext_bytes, plaintext_bytes, pk)
    picnic_write_private_key(data_bytes, ciphertext_bytes, plaintext_bytes, sk)
    }

    public func picnic_write_private_key(data: Array<Int8>, ciphertext: Array<Int8>, plaintext: Array<Int8>, buf: Array<Int8>): Int64 {
    let bytesRequired: Int64 = 1 + 3 * stateSizeBytes
    if (buf.size < bytesRequired) {
        return -1
    }
    buf[0] = (byte) parameters
    Array::copyOf(data,  stateSizeBytes)
    Array::copyOf(ciphertext,  stateSizeBytes)
    Array::copyOf(plaintext,  stateSizeBytes)
    return bytesRequired
    }

    public func picnic_write_public_key(ciphertext: Array<Int8>, plaintext: Array<Int8>, buf: Array<Int8>): Int64 {
    let bytesRequired: Int64 = 1 + 2 * stateSizeBytes
    if (buf.size < bytesRequired) {
        return -1
    }
    buf[0] = (byte) parameters
    Array::copyOf(ciphertext,  stateSizeBytes)
    Array::copyOf(plaintext,  stateSizeBytes)
    return bytesRequired
    }

    public func picnic_keygen(plaintext_bytes: Array<Int8>, ciphertext_bytes: Array<Int8>, data_bytes: Array<Int8>, random: SecureRandom) {
    let data: Array<Int64> = Array<Int64>(data_bytes.size/4)
    let plaintext: Array<Int64> = Array<Int64>(plaintext_bytes.size/4)
    let ciphertext: Array<Int64> = Array<Int64>(ciphertext_bytes.size/4)
    // generate a private key
    ivate key        random.nextBytes(data_bytes)
    Pack.littleEndianToInt(data_bytes, 0, data)
    Utils.zeroTrailingBits(data, stateSizeBits)
    // generate a plaintext block
    ext block        random.nextBytes(plaintext_bytes)
    Pack.littleEndianToInt(plaintext_bytes, 0, plaintext)
    Utils.zeroTrailingBits(plaintext, stateSizeBits)
    // computer ciphertext
    iphertext        LowMCEnc(plaintext, ciphertext, data)
    //copy back to byte array
    yte array        Pack.intToLittleEndian(data, data_bytes, 0)
    Pack.intToLittleEndian(plaintext, plaintext_bytes, 0)
    Pack.intToLittleEndian(ciphertext, ciphertext_bytes, 0)
    }

    public func LowMCEnc(plaintext: Array<Int64>, output: Array<Int64>, key: Array<Int64>) {
    let roundKey: Array<Int64> = Array<Int64>(LOWMC_MAX_WORDS)
    if (plaintext != (output))        {
            /* output will hold the intermediate state */
            System.arraycopy(plaintext, 0, output, 0, stateSizeWords) {
    }
    let current: KMatricesWithPointer = lowmcConstants.KMatrix(this,0)
    matrix_mul(roundKey, key, current.getData(), current.getMatrixPointer())
    xor_array(output, output, roundKey, 0)
    for (r in 0..= numRounds) {
        current = lowmcConstants.KMatrix(this, r)
        matrix_mul(roundKey, key, current.getData(), current.getMatrixPointer())
        substitution(output)
        current = lowmcConstants.LMatrix(this,r-1)
        matrix_mul(output, output, current.getData(), current.getMatrixPointer())
        current = lowmcConstants.RConstant(this,r-1)
        xor_array(output, output, current.getData(), current.getMatrixPointer())
        xor_array(output, output, roundKey, 0)
    }
    }

    public func substitution(state: Array<Int64>) {
    for (i in 0..numSboxes * 3) {
        let a: Int64 = Utils.getBitFromWordArray(state, i + 2)
        let b: Int64 = Utils.getBitFromWordArray(state, i + 1)
        let c: Int64 = Utils.getBitFromWordArray(state, i)
        Utils.setBitInWordArray(state, i + 2, (a ^ (b & c)))
        Utils.setBitInWordArray(state, i + 1, (a ^ b ^ (a & c)))
        Utils.setBitInWordArray(state, i,  (a ^ b ^ c ^ (a & b)))
    }
    }

    public func xor_three(output: Array<Int64>, in1: Array<Int64>, in2: Array<Int64>, in3: Array<Int64>) {
    for (i in 0..stateSizeWords) {
        output[i] = in1[i] ^ in2[i] ^ in3[i]
    }
    }

    public func xor_array(out: Array<Int64>, in1: Array<Int64>, in2: Array<Int64>, in2_offset: Int64) {
    for (i in 0..stateSizeWords) {
        out[i] = in1[i] ^ in2[i + in2_offset]
    }
    }

    public func matrix_mul(output: Array<Int64>, state: Array<Int64>, matrix: Array<Int64>, matrixOffset: Int64) {
    matrix_mul_offset(output, 0, state, 0, matrix, matrixOffset)
    }

    public func matrix_mul_offset(output: Array<Int64>, outputOffset: Int64, state: Array<Int64>, stateOffset: Int64, matrix: Array<Int64>, matrixOffset: Int64) {
    // Use temp to correctly handle the case when state = output
    = output        int prod
    let temp: Array<Int64> = Array<Int64>(LOWMC_MAX_WORDS)
    temp[stateSizeWords-1] = 0
    let wholeWords: Int64 = stateSizeBits/WORD_SIZE_BITS
    let unusedStateBits: Int64 = stateSizeWords * WORD_SIZE_BITS - stateSizeBits
    // The final word mask, with bits reversed within each byte
    each byte        int partialWordMask = -1 >>> unusedStateBits
    partialWordMask = Bits.bitPermuteStepSimple(partialWordMask, 0x55555555, 1)
    partialWordMask = Bits.bitPermuteStepSimple(partialWordMask, 0x33333333, 2)
    partialWordMask = Bits.bitPermuteStepSimple(partialWordMask, 0x0F0F0F0F, 4)
    for (i in 0..stateSizeBits) {
        prod = 0
        for (j in 0..wholeWords) {
            let index: Int64 = i * stateSizeWords + j
            prod ^= state[stateOffset + j] &                        matrix[matrixOffset + index]
        }
        if (unusedStateBits > 0) {
            int index = i * stateSizeWords + wholeWords;
                prod ^= state[stateOffset + wholeWords] &
                        matrix[matrixOffset + index] &
                        partialWordMask
        }
        Utils.setBit(temp, i, Utils.parity32(prod))
    }
    Array::copyOf(temp,  stateSizeWords)
    }

}