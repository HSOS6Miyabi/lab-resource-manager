//! Both public log list families use the effective last event time, never its
//! immutable receipt/chunk insertion time, for an explicit closed range.
use crate::core::Error;
use chrono::{DateTime, TimeDelta, Utc};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(crate) struct LogWindow {
    pub(crate) from: DateTime<Utc>,
    pub(crate) to: DateTime<Utc>,
}

impl LogWindow {
    pub(crate) fn parse(params: &HashMap<String, String>, now: DateTime<Utc>) -> Result<Self, Error> {
        let bound = |key: &str| {
            params.get(key).map(|v| DateTime::parse_from_rfc3339(v)
                .map(|date|date.with_timezone(&Utc))
                .map_err(|_|Error::bad("日志时间须为有效的 RFC3339 日期和时间"))).transpose()
        };
        let to = bound("filter.to")?.unwrap_or(now);
        let from = match bound("filter.from")? {
            Some(date) => date,
            None => to.checked_sub_signed(TimeDelta::days(7))
                .ok_or_else(||Error::bad("日志时间超出可查询范围"))?,
        };
        if from > to {
            return Err(Error::bad("起始时间不能晚于截止时间"));
        }
        Ok(Self { from, to })
    }
    pub(crate) fn response(self) -> serde_json::Value {
        serde_json::json!({"from":self.from.to_rfc3339(),"to":self.to.to_rfc3339()})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn default_and_historic_upper_are_closed_seven_day_windows() {
        let now = utc("2026-12-20T20:00:00Z");
        let mut params = HashMap::new();
        let w = LogWindow::parse(&params, now).ok().unwrap();
        assert_eq!(w.to, now);
        assert_eq!(w.from, utc("2026-12-13T20:00:00Z"));
        params.insert("filter.to".into(), "2020-02-29T08:00:00+08:00".into());
        let r = LogWindow::parse(&params, now).ok().unwrap();
        assert_eq!(r.to, utc("2020-02-29T00:00:00Z"));
        assert_eq!(r.from, utc("2020-02-22T00:00:00Z"));
    }

    #[test]
    fn offsets_order_and_extent_are_checked_without_clipping_old_dates() {
        let now = utc("2026-12-20T20:00:00Z");
        let mut params = HashMap::from([
            ("filter.from".into(), "2012-11-04T01:30:00-04:00".into()),
            ("filter.to".into(), "2012-11-04T01:30:00-05:00".into()),
        ]);
        let w = LogWindow::parse(&params, now).ok().unwrap();
        assert_eq!(w.to-w.from, TimeDelta::hours(1));
        params.insert("filter.to".into(), "2012-11-04T01:29:58-04:00".into());
        assert!(LogWindow::parse(&params, now).is_err());
        params.insert("filter.to".into(), "2012-11-04".into());
        assert!(LogWindow::parse(&params, now).is_err());
        params.remove("filter.to");
        assert_eq!(LogWindow::parse(&params, now).ok().unwrap().from, w.from);
    }
}
