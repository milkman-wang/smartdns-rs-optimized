use std::time::{Duration, Instant};

use crate::libdns::proto::rr::rdata::CNAME;

use crate::config::CNameRule;
use crate::dns::*;
use crate::middleware::*;

pub struct DnsCNameMiddleware;

#[async_trait::async_trait]
impl Middleware<DnsContext, DnsRequest, DnsResponse, DnsError> for DnsCNameMiddleware {
    async fn handle(
        &self,
        ctx: &mut DnsContext,
        req: &DnsRequest,
        next: Next<'_, DnsContext, DnsRequest, DnsResponse, DnsError>,
    ) -> Result<DnsResponse, DnsError> {
        let cname = match &ctx.domain_rule {
            Some(rule) => rule.get(|r| match &r.cname {
                Some(cname) => match cname {
                    CNameRule::Ignore => None,
                    CNameRule::Value(n) => Some(n.clone()),
                },
                None => None,
            }),
            None => None,
        };

        match cname {
            Some(mut cname) => {
                if !cname.is_fqdn() {
                    cname.set_fqdn(true);
                }

                let local_ttl = ctx.cfg().local_ttl();

                let cname_record = Record::from_rdata(
                    req.query().original().name().clone(),
                    local_ttl as u32,
                    RData::CNAME(CNAME(cname.clone())),
                );

                if req.query().query_type() == RecordType::CNAME {
                    let query = req.query().original().clone();
                    let valid_until = Instant::now() + Duration::from_secs(local_ttl);

                    Ok(DnsResponse::new_with_deadline(
                        query,
                        vec![cname_record],
                        valid_until,
                    ))
                } else {
                    let mut ctx =
                        DnsContext::new(&cname, ctx.cfg().clone(), ctx.server_opts().clone());

                    let force_no_cname = ctx.cfg().force_no_cname(
                        ctx.server_opts().rule_group.as_deref().unwrap_or_default(),
                    );
                    let new_req = req.with_cname(cname.clone());
                    match next.run(&mut ctx, &new_req).await {
                        Ok(mut lookup) => {
                            *lookup.queries_mut() = vec![req.query().original().clone()];
                            if force_no_cname {
                                // Addresses under the queried name, as if the
                                // target's records were its own.
                                let name = req.query().original().name().clone();
                                let answers = lookup.take_answers();
                                *lookup.answers_mut() = answers
                                    .into_iter()
                                    .filter(|r| r.record_type() != RecordType::CNAME)
                                    .map(|mut r| {
                                        r.set_name(name.clone());
                                        r
                                    })
                                    .collect();
                            } else {
                                lookup.answers_mut().insert(0, cname_record);
                            }
                            Ok(lookup)
                        }
                        Err(err) => Err(err),
                    }
                }
            }
            None => next.run(ctx, req).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dns_conf::RuntimeConfig, dns_mw::DnsMockMiddleware};

    async fn lookup_alias(lines: &[&str]) -> DnsResponse {
        let cfg = lines
            .iter()
            .fold(RuntimeConfig::builder(), |b, l| b.with(l))
            .with("cname /alias.example/target.example")
            .build()
            .unwrap();
        DnsMockMiddleware::mock(DnsCNameMiddleware)
            .with_a_record("target.example.", "192.0.2.7".parse().unwrap())
            .build(cfg)
            .lookup("alias.example.", RecordType::A)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_cname_rule_answers_with_cname_by_default() {
        let response = lookup_alias(&[]).await;
        assert_eq!(response.answers()[0].record_type(), RecordType::CNAME);
        assert_eq!(response.answers().len(), 2);
    }

    /// force-no-CNAME: the target's address answers for the queried name.
    #[tokio::test]
    async fn test_cname_rule_with_force_no_cname() {
        let response = lookup_alias(&["force-no-CNAME yes"]).await;
        let answers = response.answers();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].record_type(), RecordType::A);
        assert_eq!(answers[0].name().to_string(), "alias.example.");
    }
}
