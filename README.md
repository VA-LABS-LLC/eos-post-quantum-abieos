# abieos with post-quantum keys (prototype)

> [!WARNING]
> **Prototype for testing and discussion. It has had no external audit. Do not use it on a main network or with real
> assets.** Interfaces, key formats and feature digests can change. FN-DSA here follows a pre-standard version, and MAYO
> is a candidate, not a standard. Not affiliated with or endorsed by the upstream projects.
>
> **测试版，没有经过外部审计。不能用于主网，也不能用于真实资产。**

Repositories of this prototype:
[node (Spring and Alcor)](https://github.com/VA-LABS-LLC/eos-post-quantum-spring) ·
[system contracts](https://github.com/VA-LABS-LLC/eos-post-quantum-system-contracts) ·
[CDT headers](https://github.com/VA-LABS-LLC/eos-post-quantum-cdt) ·
[abieos](https://github.com/VA-LABS-LLC/eos-post-quantum-abieos) ·
[wallet](https://github.com/VA-LABS-LLC/eos-post-quantum-wallet)

**This copy reads post-quantum keys and signatures (prototype).** It is abieos b905ba4a, the version Spring 1.2.2 pins,
with eight more alternatives in `public_key` and `signature`, so that a state history reader can decode blocks, schedules
and permissions of a chain with the prototype's protocol features. The first commit holds the stock files.

- Build with `-DABIEOS_ALCOR_KEYS=ON` to read an Alcor chain: it numbers the new types from 5, Spring from 3. One build
  reads one kind of chain. Text forms are the same on both.
- A public key is 32 bytes. A signature is the whole public key and the raw signature, 1.5 to 8 KB, without a length.
- Base58 conversion takes several digits at a time. Digit by digit, as before, it grows too slow at these sizes.
- The state history ABI has `finality_extension_pq` for blocks that set a finalizer policy with post-quantum keys. Use it
  instead of `finality_extension` when the top bit of the policy's generation (byte 9 of the extension, 0x80) is set.
- Private keys of the new types are not read. `test_abieos_pq` checks all of it against strings made by `eos-post-quantum-wallet`.
- To use it, copy it over `tests/abieos` of a Spring tree.

Binary <> JSON conversion using ABIs. Compatible with languages which can interface to C; see [src/abieos.h](src/abieos.h).

Alpha release. Feedback requested.

## Packing transactions

1. Create a context: `abieos_create`
1. Use `abieos_set_abi` to load [eosjs2/src/transaction.abi](https://github.com/EOSIO/eosjs2/blob/master/src/transaction.abi) into contract 0.
1. Use `abieos_set_abi` to load the contract's ABI.
1. Use `abieos_json_to_bin` and `abieos_get_bin_hex` to convert action data to hex. Use `abieos_get_type_for_action` to get the action's type.
1. Use `abieos_json_to_bin` and `abieos_get_bin_hex` to convert transaction to hex. Use `contract = 0` and `type = abieos_string_to_name(context, "transaction")`.
1. Destroy the context: `abieos_destroy`

## Usage note

abieos expects object attributes to be in order. It will complain about missing attributes if they are out of order.

## Example data

Example action data for `abieos_json_to_bin`:

```
{
    "from": "useraaaaaaaa",
    "to": "useraaaaaaab",
    "quantity": "0.0001 SYS",
    "memo": ""
}
```

Example transaction data for `abieos_json_to_bin`:

```
{
    "expiration": "2018-06-27T20:33:54.000",
    "ref_block_num": 45323,
    "ref_block_prefix": 2628749070,
    "max_net_usage_words": 0,
    "max_cpu_usage_ms": 0,
    "delay_sec": 0,
    "context_free_actions": [],
    "actions": [{
        "account": "eosio.token",
        "name": "transfer",
        "authorization":[{
            "actor":"useraaaaaaaa",
            "permission":"active"
        }],
        "data":"608C31C6187315D6708C31C6187315D60100000000000000045359530000000000"
    }],
    "transaction_extensions":[]
}
```

## Ubuntu 16.04 with gcc 8.1.0

* Install these. You may have to build them yourself from source or find a PPA. Make them the default.
  * gcc 8.1.0
  * cmake 3.11.3
* `sudo apt install libboost-dev libboost-date-time-dev`
* remove this from CMakeLists.txt (2 places): `-fsanitize=address,undefined`

```
mkdir build
cd build
cmake ..
make
./test
```

## License

[MIT](./LICENSE)
