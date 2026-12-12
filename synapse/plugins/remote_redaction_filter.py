from synapse.module_api import ModuleApi, NOT_SPAM
from synapse.module_api.errors import Codes

#
# Synapse's config:
#
# modules:
#   - module: synapse.plugins.remote_redaction_filter.RemoteRedactionFilter
#     config:
#       local_server_names:
#         - example.org

class RemoteRedactionFilter:
    def __init__(self, config: dict, api: ModuleApi):
        self.local_servers = set(
            config.get("local_server_names", [])
        )

        api.register_spam_checker_callbacks(
            check_event_for_spam=self.check_event_for_spam
        )

    async def check_event_for_spam(self, event):
        # Only filter Matrix redaction events
        if event.type != "m.room.redaction":
            return NOT_SPAM

        # Extract the homeserver from the sender MXID
        sender_domain = event.sender.rsplit(":", 1)[-1]

        # Allow redactions from our own homeservers
        if sender_domain in self.local_servers:
            return NOT_SPAM

        # Reject redactions originating from remote servers
        return Codes.FORBIDDEN
