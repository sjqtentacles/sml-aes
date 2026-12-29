(* test.sml - AES test suite. NIST FIPS 197 test vectors. *)

structure AesTests =
struct
  open Harness

  fun fromHex s =
    let fun n c = if c >= #"0" andalso c <= #"9" then Char.ord c - 48
                  else Char.ord c - 87
        val len = String.size s
    in String.implode (List.tabulate (len div 2, fn i =>
         Char.chr (n (String.sub (s, i*2)) * 16 + n (String.sub (s, i*2+1)))))
    end

  fun toHex s =
    let val h = "0123456789abcdef"
    in String.concat (List.tabulate (String.size s, fn i =>
         let val b = Char.ord (String.sub (s, i))
         in String.implode [String.sub (h, b div 16), String.sub (h, b mod 16)]
         end))
    end

  fun runEcb128 () =
    let
      val () = section "AES-128 ECB (FIPS 197 Appendix B)"
      val key = fromHex "2b7e151628aed2a6abf7158809cf4f3c"
      val pt  = fromHex "3243f6a8885a308d313198a2e0370734"
      val ct  = fromHex "3925841d02dc09fbdc118597196a0b32"
      val k   = AesBlock.expand128 key
      val ()  = checkString "encrypt" (toHex ct, toHex (AesBlock.encrypt k pt))
      val ()  = checkString "decrypt" (toHex pt, toHex (AesBlock.decrypt k ct))
    in () end

  fun runEcb256 () =
    let
      val () = section "AES-256 ECB (FIPS 197 Appendix B)"
      val key = fromHex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
      val pt  = fromHex "00112233445566778899aabbccddeeff"
      val ct  = fromHex "8ea2b7ca516745bfeafc49904b496089"
      val k   = AesBlock.expand256 key
      val ()  = checkString "encrypt" (toHex ct, toHex (AesBlock.encrypt k pt))
      val ()  = checkString "decrypt" (toHex pt, toHex (AesBlock.decrypt k ct))
    in () end

  fun runCbc () =
    let
      val () = section "AES-128 CBC (NIST SP 800-38A)"
      val key = fromHex "2b7e151628aed2a6abf7158809cf4f3c"
      val iv  = fromHex "000102030405060708090a0b0c0d0e0f"
      val pt  = fromHex "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
      val ct  = fromHex "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
      val () = checkString "CBC encrypt" (toHex ct, toHex (AesCbc.encrypt key iv pt))
      val () = checkString "CBC decrypt" (toHex pt, toHex (AesCbc.decrypt key iv ct))
    in () end

  fun runCtr () =
    let
      val () = section "AES-128 CTR (NIST SP 800-38A)"
      val key = fromHex "2b7e151628aed2a6abf7158809cf4f3c"
      val ctr = fromHex "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
      val pt  = fromHex "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
      val ct  = AesCtr.encrypt key ctr pt
      val () = check "CTR encrypt length" (String.size ct = String.size pt)
      val () = checkString "CTR decrypt" (toHex pt, toHex (AesCtr.decrypt key ctr ct))
      val () = check "CTR different from plaintext" (ct <> pt)
    in () end

  fun runGcm () =
    let
      val () = section "AES-128 GCM"
      val key = fromHex "00000000000000000000000000000000"
      val iv  = fromHex "000000000000000000000000"
      val pt  = "Hello, AES-GCM!"
      val aad = "header"
      val sealed = AesGcm.seal key iv aad pt
      val opened = AesGcm.open' key iv aad sealed
      val () = check "sealed length = pt + 16" (String.size sealed = String.size pt + 16)
      val () = check "open succeeds" (opened = SOME pt)
      val tampered = String.substring (sealed, 0, String.size sealed - 1) ^
                     String.str (Char.chr ((Char.ord (String.sub (sealed, String.size sealed - 1)) + 1) mod 256))
      val () = check "tampered fails" (AesGcm.open' key iv aad tampered = NONE)
      val () = check "wrong aad fails" (AesGcm.open' key iv "wrong" sealed = NONE)
    in () end

  (* Byte-exact GCM known-answer tests (McGrew & Viega, "The Galois/Counter
     Mode of Operation (GCM)" Appendix B; also the de-facto NIST GCM vectors).
     These pin the GHASH/tag computation so it cannot silently regress to a
     non-interoperable tag while still round-tripping. *)
  fun runGcmKat () =
    let
      val () = section "AES-GCM known-answer (McGrew/NIST)"
      val iv  = fromHex "cafebabefacedbaddecaf888"
      val pt  = fromHex ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a3"
                       ^ "18a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
      val aad = fromHex "feedfacedeadbeeffeedfacedeadbeefabaddad2"
      (* Test Case 4: AES-128-GCM *)
      val k128 = fromHex "feffe9928665731c6d6a8f9467308308"
      val exp128 = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                 ^ "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
                 ^ "5bc94fbc3221a5db94fae95ae7121a47"
      val () = checkString "AES-128-GCM seal (case 4)"
                 (exp128, toHex (AesGcm.seal k128 iv aad pt))
      val () = check "AES-128-GCM open (case 4)"
                 (AesGcm.open' k128 iv aad (fromHex exp128) = SOME pt)
      (* Test Case 16: AES-256-GCM *)
      val k256 = fromHex ("feffe9928665731c6d6a8f9467308308"
                        ^ "feffe9928665731c6d6a8f9467308308")
      val exp256 = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
                 ^ "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                 ^ "76fc6ece0f4e1768cddf8853bb2d551b"
      val () = checkString "AES-256-GCM seal (case 16)"
                 (exp256, toHex (AesGcm.seal k256 iv aad pt))
      val () = check "AES-256-GCM open (case 16)"
                 (AesGcm.open' k256 iv aad (fromHex exp256) = SOME pt)
    in () end

  (* GCM with an IV that is not 12 bytes. Cases 5 and 6 are McGrew & Viega's;
     the last IV was solved for so that the pre-counter block ends in ffffffff
     and the 32-bit counter wraps at once (expected value computed with
     OpenSSL). *)
  fun runGcmIv () =
    let
      val () = section "AES-GCM IV lengths other than 12"
      val key = fromHex "feffe9928665731c6d6a8f9467308308"
      val pt  = fromHex ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a3"
                       ^ "18a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
      val aad = fromHex "feedfacedeadbeeffeedfacedeadbeefabaddad2"
      fun kat name iv expected =
        ( checkString (name ^ " seal")
            (expected, toHex (AesGcm.seal key iv aad pt) handle e => exnName e)
        ; check (name ^ " open")
            ((AesGcm.open' key iv aad (fromHex expected) = SOME pt) handle _ => false) )
      val () = kat "8-byte IV (case 5)" (fromHex "cafebabefacedbad")
                 ("61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
                ^ "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
                ^ "3612d2e79e3b0785561be14aaca2fccb")
      val () = kat "60-byte IV (case 6)"
                 (fromHex ("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318"
                         ^ "a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b"))
                 ("8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
                ^ "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"
                ^ "619cc5aefffe0bfa462af43c1699d050")
      val () = kat "counter wraps in 32 bits" (fromHex "932a0a298183cc1dcb08496dc6e70ae4")
                 ("5db971a02c783f83574406d6024a0d4056428a3dced1f66912615549a139d773"
                ^ "43b08447b1f37f37e48cf66b4ede0d58c9bb6d4fc63be2ba0a0deae0"
                ^ "5396a2e31cba8c66d112ee1a2c6be454")
      val iv13 = String.substring (pt, 0, 13)
      val () = check "IVs differing only in trailing zeros do not collide"
                 (AesGcm.seal key iv13 aad pt
                    <> AesGcm.seal key (iv13 ^ "\000\000\000") aad pt)
      (* Every tag byte takes part in the comparison. *)
      val iv = fromHex "cafebabefacedbaddecaf888"
      val sealed = AesGcm.seal key iv aad pt
      fun flip i = String.implode (List.tabulate (String.size sealed, fn j =>
        let val c = String.sub (sealed, j)
        in if i = j then Char.chr ((Char.ord c + 128) mod 256) else c end))
      val () = check "a flipped bit in any tag byte is rejected"
                 (List.all (fn i => AesGcm.open' key iv aad
                                      (flip (String.size sealed - 16 + i)) = NONE)
                    (List.tabulate (16, fn i => i)))
    in () end

  fun runLengths () =
    let
      val () = section "Argument lengths"
      fun bytes n = String.implode (List.tabulate (n, fn i => Char.chr (i mod 256)))
      fun bad name want f =
        check name ((ignore (f () : string); false)
                    handle AesBlock.BadLength got => got = want | _ => false)
      val k16 = bytes 16
      val b16 = bytes 16
      val () = List.app (fn n =>
          let val s = Int.toString n and k = bytes n and want = ("key", n)
          in
            bad ("ECB " ^ s ^ "-byte key") want (fn () => AesEcb.encrypt k "" b16);
            bad ("CBC " ^ s ^ "-byte key") want (fn () => AesCbc.decrypt k b16 b16);
            bad ("CTR " ^ s ^ "-byte key") want (fn () => AesCtr.encrypt k b16 b16);
            bad ("GCM " ^ s ^ "-byte key") want (fn () => AesGcm.seal k (bytes 12) "" b16)
          end) [0, 15, 17, 20, 31, 33]
      fun keyLen f k () = Int.toString (AesBlock.keySize (f k))
      val () = bad "expand128 of 24 bytes" ("key", 24) (keyLen AesBlock.expand128 (bytes 24))
      val () = bad "expand192 of 32 bytes" ("key", 32) (keyLen AesBlock.expand192 (bytes 32))
      val () = bad "expand256 of 33 bytes" ("key", 33) (keyLen AesBlock.expand256 (bytes 33))
      val () = bad "ECB encrypt 17 bytes" ("input", 17) (fn () => AesEcb.encrypt k16 "" (bytes 17))
      val () = bad "ECB decrypt 15 bytes" ("input", 15) (fn () => AesEcb.decrypt k16 "" (bytes 15))
      val () = bad "CBC encrypt 17 bytes" ("input", 17) (fn () => AesCbc.encrypt k16 b16 (bytes 17))
      val () = bad "CBC encrypt 15 bytes" ("input", 15) (fn () => AesCbc.encrypt k16 b16 (bytes 15))
      val () = bad "CBC decrypt 31 bytes" ("input", 31) (fn () => AesCbc.decrypt k16 b16 (bytes 31))
      val () = bad "CBC encrypt 8-byte IV" ("iv", 8) (fn () => AesCbc.encrypt k16 (bytes 8) b16)
      val () = bad "CBC encrypt 20-byte IV" ("iv", 20) (fn () => AesCbc.encrypt k16 (bytes 20) b16)
      val () = bad "CBC decrypt 20-byte IV" ("iv", 20) (fn () => AesCbc.decrypt k16 (bytes 20) b16)
      val () = bad "CTR 8-byte IV" ("iv", 8) (fn () => AesCtr.encrypt k16 (bytes 8) b16)
      val () = bad "CTR 20-byte IV" ("iv", 20) (fn () => AesCtr.encrypt k16 (bytes 20) b16)
      val () = bad "GCM empty IV" ("iv", 0) (fn () => AesGcm.seal k16 "" "" b16)
      val k = AesBlock.expand128 k16
      val () = bad "block encrypt 32 bytes" ("block", 32) (fn () => AesBlock.encrypt k (bytes 32))
      val () = bad "block decrypt 12 bytes" ("block", 12) (fn () => AesBlock.decrypt k (bytes 12))
      val () = checkString "empty ECB, CBC and CTR input stays empty"
                 ("", AesEcb.encrypt k16 "" "" ^ AesCbc.encrypt k16 b16 "" ^ AesCtr.encrypt k16 b16 "")
      val () = check "24-byte key round-trips in CBC"
                 (AesCbc.decrypt (bytes 24) b16 (AesCbc.encrypt (bytes 24) b16 (bytes 48)) = bytes 48)
    in () end

  fun runRoundtrip () =
    let
      val () = section "AES roundtrip properties"
      val key128 = String.implode (List.tabulate (16, fn i => Char.chr i))
      val key256 = String.implode (List.tabulate (32, fn i => Char.chr i))
      val blk    = String.implode (List.tabulate (16, fn i => Char.chr (i * 7 mod 256)))
      val k128   = AesBlock.expand128 key128
      val k256   = AesBlock.expand256 key256
      val () = check "AES-128 encrypt/decrypt roundtrip"
        (AesBlock.decrypt k128 (AesBlock.encrypt k128 blk) = blk)
      val () = check "AES-256 encrypt/decrypt roundtrip"
        (AesBlock.decrypt k256 (AesBlock.encrypt k256 blk) = blk)
      val () = check "AES-128 different keys give different ciphertexts"
        (AesBlock.encrypt k128 blk <> AesBlock.encrypt k256 blk)
    in () end

  (* Generator: a raw byte string of exactly n bytes (each char is one byte,
     0-255, via Char.chr -- never hex). *)
  fun genBytesLen (n : int) : string Check.gen =
    Check.map (String.implode o List.map Char.chr) (Check.listOfLen n (Check.choose (0, 255)))

  (* Variable-length raw byte string, 0..300 bytes -- for AES-CTR plaintexts,
     which need no padding since CTR is a stream cipher. *)
  val genPt : string Check.gen =
    Check.bind (Check.choose (0, 300)) genBytesLen

  (* Don't render raw bytes in failure output; length is enough for a
     property-test show function. *)
  fun showBytes s = "<" ^ Int.toString (String.size s) ^ " bytes>"

  fun runProps () =
    let
      val () = section "AES: properties (sml-check)"

      val () =
        Harness.check "prop: AES-128 CTR encrypt/decrypt round-trips"
          (case Check.quickCheck
                  (Check.forAll
                     (Check.tuple3 (genBytesLen 16, genBytesLen 16, genPt))
                     (fn (key, iv, pt) => showBytes key ^ " " ^ showBytes iv ^ " " ^ showBytes pt)
                     (fn (key, iv, pt) =>
                        AesCtr.decrypt key iv (AesCtr.encrypt key iv pt) = pt)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: AES-256 CTR encrypt/decrypt round-trips"
          (case Check.quickCheck
                  (Check.forAll
                     (Check.tuple3 (genBytesLen 32, genBytesLen 16, genPt))
                     (fn (key, iv, pt) => showBytes key ^ " " ^ showBytes iv ^ " " ^ showBytes pt)
                     (fn (key, iv, pt) =>
                        AesCtr.decrypt key iv (AesCtr.encrypt key iv pt) = pt)) of
               Check.Passed _ => true
             | Check.Failed _ => false)

      val () =
        Harness.check "prop: AES-128 single-block encrypt/decrypt round-trips"
          (case Check.quickCheck
                  (Check.forAll
                     (Check.tuple2 (genBytesLen 16, genBytesLen 16))
                     (fn (key, blk) => showBytes key ^ " " ^ showBytes blk)
                     (fn (key, blk) =>
                        let val k = AesBlock.expand128 key
                        in AesBlock.decrypt k (AesBlock.encrypt k blk) = blk end)) of
               Check.Passed _ => true
             | Check.Failed _ => false)
    in () end

  fun run () =
    ( runEcb128 ()
    ; runEcb256 ()
    ; runCbc ()
    ; runCtr ()
    ; runGcm ()
    ; runGcmKat ()
    ; runGcmIv ()
    ; runLengths ()
    ; runRoundtrip ()
    ; runProps () )
end
