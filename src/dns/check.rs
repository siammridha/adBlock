//! The dashboard's "Check domain": what this server would answer for a name.
//! Nothing is counted or logged, so a check does not look like real traffic.

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use serde::Serialize;

use super::lookup::query_for;
use super::plan::{self, QueryPlan, Verdict};
use super::response::{rcode_str, summarize_answers};
use super::DnsService;

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckOutcome {
    Allowed,
    Blocked,
    Rewritten,
    Failed,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct DomainCheck {
    pub outcome: CheckOutcome,
    /// The addresses, why it is blocked, or what went wrong.
    pub detail: String,
}

impl DnsService {
    /// Asks an upstream server when the rules alone do not decide, because an
    /// answer can be blocked for what is in it.
    pub async fn check(&self, domain: &str) -> Result<DomainCheck, String> {
        let first = self.check_type(domain, RecordType::A).await?;
        let decided = matches!(first.outcome, CheckOutcome::Blocked | CheckOutcome::Rewritten);
        if decided || !self.live().settings.enable_ipv6 {
            return Ok(first);
        }
        let second = self.check_type(domain, RecordType::AAAA).await?;
        Ok(if second.outcome == CheckOutcome::Blocked { second } else { first })
    }

    async fn check_type(&self, domain: &str, qtype: RecordType) -> Result<DomainCheck, String> {
        let request = query_for(domain, qtype)?;
        let plan = plan::plan_query(&request, &self.rewrites, &self.adblock, true);
        let QueryPlan::Answer { query, domain, verdict } = plan else {
            return Err(format!("cannot check '{domain}'"));
        };
        let (outcome, answer) = match verdict {
            Verdict::Blocked { attribution } => {
                return Ok(DomainCheck { outcome: CheckOutcome::Blocked, detail: attribution });
            }
            Verdict::Rewrite(answers) => {
                (CheckOutcome::Rewritten, self.rewrite_response(&request, &query, answers).await)
            }
            Verdict::Nodata | Verdict::Resolve(_) => match self.find(&query).await {
                Ok(answer) => (CheckOutcome::Allowed, answer),
                Err(detail) => return Ok(DomainCheck { outcome: CheckOutcome::Failed, detail }),
            },
        };
        if outcome == CheckOutcome::Allowed {
            if let Some(detail) = self.refusal(&domain, &answer) {
                return Ok(DomainCheck { outcome: CheckOutcome::Blocked, detail });
            }
        }
        let detail = match answer.metadata.response_code {
            ResponseCode::NoError => summarize_answers(&answer),
            code => rcode_str(code).to_string(),
        };
        Ok(DomainCheck { outcome, detail })
    }
}
