/* SPDX-License-Identifier: Apache-2.0
 * mldsa-native configuration: ML-DSA-87 only; deterministic internal API (no randombytes dependency). */
#ifndef KILN_MLDSA_CONFIG_H
#define KILN_MLDSA_CONFIG_H
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX mldsa87
#define MLD_CONFIG_NO_RANDOMIZED_API
#ifdef KILN_VERIFY_ONLY
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#endif
#ifdef KILN_REDUCE_RAM
#define MLD_CONFIG_REDUCE_RAM
#endif
#endif
