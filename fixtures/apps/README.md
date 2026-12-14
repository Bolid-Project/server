# App-level fixtures

Shape trees and ShEx schemas for the client-client Solid specifications on
[solidproject.org/TR](https://solidproject.org/TR/), so that a pod can make
sure the data apps write follows them:

| Directory | Spec | Plant on the app's folder |
| --- | --- | --- |
| `chat/` | [Solid Chat](https://solid.github.io/chat/) | `chat/shapetrees.ttl#chat` |
| `erp/` | [Solid ERP](https://solid.github.io/erp/) (Goods/Services Provider) | `erp/shapetrees.ttl#gsp` |

Copy a directory into the pod (or serve it anywhere over HTTPS), then write
the folder's `.shapetree` manager with a root assignment to the tree. The
flows each spec describes run against them in
`crates/bolid-server/tests/apps.rs`.
