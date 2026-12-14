//! The pod's authorization system: Web Access Control, or Access Control
//! Policy with the `acp` feature. Both read the `.acl` auxiliary resources
//! and answer with the same [`Access`], so handlers don't care which one
//! runs.

use bolid_ldp::ResourcePath;
use bolid_storage::FsStore;
use bolid_wac::{Access, Requester, Wac, WacError};
use oxrdf::Graph;

use crate::config::{AccessConfig, AccessSystem};
use crate::wac::StoreAcls;

#[derive(Debug, Clone)]
pub struct Authorizer {
    system: AccessSystem,
    wac: bolid_wac::Settings,
    #[cfg(feature = "acp")]
    acp: bolid_acp::Settings,
}

impl Authorizer {
    pub fn new(config: &AccessConfig) -> Self {
        Self {
            system: config.system,
            wac: bolid_wac::Settings {
                strict_origin: config.strict_origin,
            },
            #[cfg(feature = "acp")]
            acp: bolid_acp::Settings {
                owners: config.owner.iter().cloned().collect(),
            },
        }
    }

    pub fn system(&self) -> AccessSystem {
        self.system
    }

    /// Modes granted on `path` to `who` and to the public.
    pub async fn access(
        &self,
        store: &FsStore,
        base_url: &str,
        path: &ResourcePath,
        who: &Requester<'_>,
    ) -> Result<Access, WacError> {
        let acls = StoreAcls { store, base_url };
        match self.system {
            AccessSystem::Wac => Wac::new(&acls, base_url, &self.wac).access(path, who).await,
            #[cfg(feature = "acp")]
            AccessSystem::Acp => {
                bolid_acp::Acp::new(&acls, base_url, &self.acp)
                    .access(path, who)
                    .await
            }
            #[cfg(not(feature = "acp"))]
            AccessSystem::Acp => unreachable!("the configuration refuses ACP without the feature"),
        }
    }

    /// Whether a root ACL or ACR document keeps someone in control of the
    /// root container `root`.
    pub fn grants_control(&self, graph: &Graph, root: &str) -> bool {
        match self.system {
            AccessSystem::Wac => bolid_wac::grants_control(graph, root),
            #[cfg(feature = "acp")]
            AccessSystem::Acp => bolid_acp::grants_control(graph, root),
            #[cfg(not(feature = "acp"))]
            AccessSystem::Acp => false,
        }
    }

    /// The root document giving `owner` full control, as Turtle.
    pub fn owner_document(&self, owner: &str) -> Option<String> {
        match self.system {
            AccessSystem::Wac => bolid_wac::owner_acl(owner),
            #[cfg(feature = "acp")]
            AccessSystem::Acp => bolid_acp::owner_acr(owner),
            #[cfg(not(feature = "acp"))]
            AccessSystem::Acp => None,
        }
    }

    /// The ACL (or ACR) of the single document `resource` letting everyone
    /// read it and `owner` control it, as Turtle.
    pub fn public_read_document(&self, owner: &str, resource: &str) -> Option<String> {
        match self.system {
            AccessSystem::Wac => bolid_wac::public_read_acl(owner, resource),
            #[cfg(feature = "acp")]
            AccessSystem::Acp => bolid_acp::public_read_acr(owner, resource),
            #[cfg(not(feature = "acp"))]
            AccessSystem::Acp => None,
        }
    }
}
