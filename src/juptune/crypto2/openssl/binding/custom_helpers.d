/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.binding.custom_helpers;

import juptune.core.util                  : Result;
import juptune.crypto2.openssl.binding.bn : BIGNUM, BN_new, BN_hex2bn, BN_free;

Result opensslErrorToResult(string context) @nogc nothrow
{
    import core.stdc.string : strlen;

    import juptune.core.ds                      : String;
    import juptune.crypto2.openssl.binding.err  : ERR_error_string_n, ERR_get_error;

    enum OpenSslError { error }
    char[128] buffer;

    ERR_error_string_n(ERR_get_error(), &buffer[0], buffer.length);

    return Result.make(
        OpenSslError.error,
        context,
        String(buffer[0..strlen(&buffer[0])])
    );
}

BIGNUM* opensslBigEndianFromBytes(bool isPrivate)(scope const(ubyte)[] bytes)
out(r; r !is null, "bug: result is null?")
{
    import core.stdc.stdlib : malloc, free;
    import juptune.core.util.conv : toBase16, IntToHexCharBuffer;

    static if(isPrivate)
        alias newBn = BN_secure_new;
    else
        alias newBn = BN_new;

    static if(isPrivate)
        static assert(false, "TODO");
    else
    {
        alias allocHexBuffer = malloc;
        alias freeHexBuffer = free;
    }

    if(bytes.length == 0)
        return BN_new();

    IntToHexCharBuffer buffer;
    char[] hexBuffer = (cast(char*)allocHexBuffer((bytes.length*  2) + 1))[0..(bytes.length*  2) + 1];
    scope(exit) freeHexBuffer(hexBuffer.ptr);

    foreach(i, byte_; bytes)
    {
        const slice = toBase16(byte_, buffer);
        if(byte_ < 0x10)
        {
            hexBuffer[i*2] = '0';
            hexBuffer[(i*2)+1] = slice[$-1];
        }
        else
            hexBuffer[i*2..(i*2)+2] = slice[$-2..$];
    }
    hexBuffer[$-1] = '\0';

    auto result = newBn();
    const length = BN_hex2bn(&result, hexBuffer.ptr);
    assert(length != 0, "bug: BN_hex2bin somehow failed?");

    return result;
}
///
unittest
{
    auto zero = opensslBigEndianFromBytes!false([0]);
    auto deadbeef = opensslBigEndianFromBytes!false([0xDE, 0xAD, 0xBE, 0xEF]);
    auto manyBytes = opensslBigEndianFromBytes!false([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00]); // @suppress(dscanner.style.long_line)

    scope(exit)
    {
        BN_free(zero);
        BN_free(deadbeef);
        BN_free(manyBytes);
    }
}