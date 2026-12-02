/* SPDX-License-Identifier: Apache-2.0 */
#ifndef KILN_AGENT_H
#define KILN_AGENT_H
void kiln_agent_boot(void);      /* state load, genesis, boot self-test; may reboot (rollback) */
void kiln_agent_task(void *arg); /* check-in loop; never returns */
#endif
