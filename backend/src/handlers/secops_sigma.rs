#![allow(clippy::type_complexity)]

use super::secops::{event_field, rule_matches, TelemetryInput};
use crate::error::{AppError, AppResult};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaCondition {
    pub field: String,
    pub operator: String,
    pub values: Vec<String>,
    #[serde(default)]
    pub match_all: bool,
    #[serde(default)]
    pub modifiers: Vec<String>,
}

pub type SigmaSelection = Vec<Vec<SigmaCondition>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SigmaExpr {
    Ref {
        name: String,
    },
    Not {
        expr: Box<SigmaExpr>,
    },
    And {
        left: Box<SigmaExpr>,
        right: Box<SigmaExpr>,
    },
    Or {
        left: Box<SigmaExpr>,
        right: Box<SigmaExpr>,
    },
    Quantifier {
        mode: String,
        #[serde(default)]
        count: Option<usize>,
        keys: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaRuleSpec {
    #[serde(default = "default_detection_kind")]
    pub kind: String,
    #[serde(default)]
    pub event_type: String,
    pub selections: BTreeMap<String, SigmaSelection>,
    pub expression: SigmaExpr,
}

fn default_detection_kind() -> String {
    "detection".to_string()
}

impl SigmaRuleSpec {
    pub fn first_condition(&self) -> Option<(String, String, String)> {
        for selection in self.selections.values() {
            for group in selection {
                for condition in group {
                    if let Some(first) = condition.values.first() {
                        return Some((
                            condition.field.clone(),
                            condition.operator.clone(),
                            first.clone(),
                        ));
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigmaCorrelationSpec {
    #[serde(default = "default_correlation_kind")]
    pub kind: String,
    pub correlation_type: String,
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub group_by: Vec<String>,
    #[serde(default)]
    pub value_field: Option<String>,
    pub timespan_seconds: i64,
    pub threshold: i64,
    pub condition_op: String,
}

pub fn default_correlation_kind() -> String {
    "correlation".to_string()
}

#[derive(Debug, Clone)]
pub struct SigmaCorrelationDraft {
    pub correlation_type: String,
    pub rule_refs: Vec<String>,
    pub group_by: Vec<String>,
    pub value_field: Option<String>,
    pub timespan_seconds: i64,
    pub threshold: i64,
    pub condition_op: String,
}

#[derive(Debug, Clone)]
pub struct SigmaDocument {
    pub title: String,
    pub yaml_id: Option<String>,
    pub severity: String,
    pub mitre: String,
    pub event_type: String,
    pub detection: Option<SigmaRuleSpec>,
    pub correlation: Option<SigmaCorrelationDraft>,
}

fn yaml_str(mapping: &serde_yaml::Mapping, key: &str) -> Option<String> {
    let key = serde_yaml::Value::String(key.to_string());
    match mapping.get(&key)? {
        serde_yaml::Value::String(value) => Some(value.trim().to_string()),
        serde_yaml::Value::Number(value) => Some(value.to_string()),
        serde_yaml::Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn map_sigma_severity(level: Option<&str>) -> &'static str {
    match level.unwrap_or("high").trim().to_lowercase().as_str() {
        "critical" => "critica",
        "high" => "alta",
        "medium" => "media",
        "low" | "informational" => "baja",
        _ => "alta",
    }
}

pub fn map_sigma_field(field: &str) -> String {
    match field {
        "Image" | "NewProcessName" | "ProcessName" => "process_name".to_string(),
        "CommandLine" | "ProcessCommandLine" => "command_line".to_string(),
        "User" | "UserName" | "TargetUserName" | "SubjectUserName" => "user_name".to_string(),
        "SourceIp" | "SourceIP" | "SrcIp" | "RemoteIp" | "SourceAddress" => "source_ip".to_string(),
        "DestinationIp" | "DestinationIP" | "DestIp" | "DestinationAddress" => {
            "dest_ip".to_string()
        }
        "TargetFilename" | "ImageLoaded" | "FilePath" => "file_path".to_string(),
        "Hashes" | "Hash" | "SHA256" => "file_hash".to_string(),
        "EventID" | "EventType" => "event_type".to_string(),
        other => format!("raw.{}", other.to_lowercase()),
    }
}

fn sigma_operator(modifiers: &[&str]) -> &'static str {
    let lower: Vec<String> = modifiers.iter().map(|m| m.to_lowercase()).collect();
    if lower.iter().any(|m| m == "cidr") {
        "cidr"
    } else if lower.iter().any(|m| m == "contains") {
        "contains"
    } else if lower.iter().any(|m| m == "endswith") {
        "suffix"
    } else if lower.iter().any(|m| m == "startswith") {
        "prefix"
    } else if lower.iter().any(|m| m == "re") {
        "regex"
    } else if lower.iter().any(|m| m == "gt") {
        "gt"
    } else if lower.iter().any(|m| m == "lt") {
        "lt"
    } else {
        "equals"
    }
}

fn sigma_event_type(mapping: &serde_yaml::Mapping) -> String {
    let Some(logsource) = mapping
        .get(serde_yaml::Value::String("logsource".to_string()))
        .and_then(serde_yaml::Value::as_mapping)
    else {
        return String::new();
    };
    let category = yaml_str(logsource, "category")
        .unwrap_or_default()
        .to_lowercase();
    match category.as_str() {
        "process_creation" | "process_creation_linux" | "process_creation_windows" => {
            "process_start".to_string()
        }
        "network_connection" => "network_connection".to_string(),
        "file_event" | "file_creation" | "file_delete" => "file_event".to_string(),
        "dns_query" | "dns" => "dns_query".to_string(),
        "registry_event" | "registry_set" | "registry_add" => "registry_event".to_string(),
        other => other.to_string(),
    }
}

fn sigma_mitre(mapping: &serde_yaml::Mapping) -> String {
    let Some(tags) = mapping
        .get(serde_yaml::Value::String("tags".to_string()))
        .and_then(serde_yaml::Value::as_sequence)
    else {
        return String::new();
    };
    let mut techniques: Vec<String> = tags
        .iter()
        .filter_map(serde_yaml::Value::as_str)
        .filter_map(|tag| {
            let lowered = tag.trim().to_lowercase();
            lowered
                .strip_prefix("attack.t")
                .map(|rest| format!("T{}", rest.to_uppercase()))
                .or_else(|| {
                    lowered
                        .strip_prefix("attack.")
                        .filter(|rest| rest.starts_with('t'))
                        .map(|rest| rest.to_uppercase())
                })
        })
        .collect();
    techniques.sort();
    techniques.dedup();
    techniques.join(", ")
}

fn parse_timespan_seconds(raw: &str) -> AppResult<i64> {
    let raw = raw.trim().to_lowercase();
    if raw.is_empty() {
        return Ok(300);
    }
    let (number, unit) = raw.split_at(raw.len().saturating_sub(1));
    let value: i64 = number
        .parse()
        .map_err(|_| AppError::bad_request("timespan Sigma inválido (ej. 5m, 1h, 24h)"))?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(AppError::bad_request("unidad de timespan Sigma inválida")),
    };
    let seconds = value.saturating_mul(multiplier);
    if !(30..=604_800).contains(&seconds) {
        return Err(AppError::bad_request(
            "timespan Sigma debe estar entre 30s y 7d",
        ));
    }
    Ok(seconds)
}

fn selection_keys_from_yaml(detection: &serde_yaml::Mapping) -> Vec<String> {
    detection
        .keys()
        .filter_map(serde_yaml::Value::as_str)
        .filter(|key| *key != "condition")
        .map(str::to_string)
        .collect()
}

fn parse_sigma_selections(detection: &serde_yaml::Mapping) -> BTreeMap<String, SigmaSelection> {
    let mut selections = BTreeMap::new();
    for key in selection_keys_from_yaml(detection) {
        let Some(selection) = detection.get(serde_yaml::Value::String(key.clone())) else {
            continue;
        };
        let maps: Vec<&serde_yaml::Mapping> = match selection {
            serde_yaml::Value::Mapping(map) => vec![map],
            serde_yaml::Value::Sequence(items) => items
                .iter()
                .filter_map(serde_yaml::Value::as_mapping)
                .collect(),
            _ => Vec::new(),
        };
        let mut groups: SigmaSelection = Vec::new();
        for map in maps {
            let mut group: Vec<SigmaCondition> = Vec::new();
            for (field_key, field_value) in map {
                let Some(field_key) = field_key.as_str() else {
                    continue;
                };
                let parts: Vec<&str> = field_key.split('|').collect();
                let field = map_sigma_field(parts[0]);
                let modifiers = &parts[1..];
                let operator = sigma_operator(modifiers).to_string();
                let match_all = modifiers.iter().any(|m| m.eq_ignore_ascii_case("all"));
                let modifiers: Vec<String> = modifiers
                    .iter()
                    .map(|m| m.trim().to_ascii_lowercase())
                    .filter(|m| !m.is_empty())
                    .collect();
                let mut values: Vec<String> = match field_value {
                    serde_yaml::Value::Sequence(items) => items
                        .iter()
                        .filter_map(|item| match item {
                            serde_yaml::Value::String(s) => Some(s.trim().to_string()),
                            serde_yaml::Value::Number(n) => Some(n.to_string()),
                            serde_yaml::Value::Bool(b) => Some(b.to_string()),
                            _ => None,
                        })
                        .filter(|value| !value.is_empty())
                        .collect(),
                    serde_yaml::Value::String(value) => {
                        let value = value.trim().to_string();
                        if value.is_empty() {
                            Vec::new()
                        } else {
                            vec![value]
                        }
                    }
                    serde_yaml::Value::Number(value) => vec![value.to_string()],
                    serde_yaml::Value::Bool(value) => vec![value.to_string()],
                    _ => Vec::new(),
                };
                if operator == "regex" {
                    values.retain(|value| regex::Regex::new(value).is_ok());
                }
                if values.is_empty() {
                    continue;
                }
                group.push(SigmaCondition {
                    field,
                    operator,
                    values,
                    match_all,
                    modifiers,
                });
            }
            if !group.is_empty() {
                groups.push(group);
            }
        }
        if !groups.is_empty() {
            selections.insert(key, groups);
        }
    }
    selections
}

fn tokenize_condition(condition: &str) -> AppResult<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in condition.chars() {
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(current.clone());
                current.clear();
            }
        } else if ch == '(' || ch == ')' {
            if !current.is_empty() {
                tokens.push(current.clone());
                current.clear();
            }
            tokens.push(ch.to_string());
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return Err(AppError::bad_request("condition Sigma vacía"));
    }
    Ok(tokens)
}

struct ConditionParser<'a> {
    tokens: Vec<String>,
    pos: usize,
    keys: &'a [String],
}

impl<'a> ConditionParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn peek_lower(&self) -> Option<String> {
        self.peek().map(str::to_lowercase)
    }

    fn consume(&mut self) -> Option<String> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn parse_or(&mut self) -> AppResult<SigmaExpr> {
        let mut left = self.parse_and()?;
        while self.peek_lower().as_deref() == Some("or") {
            self.consume();
            let right = self.parse_and()?;
            left = SigmaExpr::Or {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> AppResult<SigmaExpr> {
        let mut left = self.parse_not()?;
        while self.peek_lower().as_deref() == Some("and") {
            self.consume();
            let right = self.parse_not()?;
            left = SigmaExpr::And {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> AppResult<SigmaExpr> {
        if self.peek_lower().as_deref() == Some("not") {
            self.consume();
            let expr = self.parse_not()?;
            return Ok(SigmaExpr::Not {
                expr: Box::new(expr),
            });
        }
        self.parse_primary()
    }

    fn resolve_pattern(&self, pattern: &str) -> AppResult<Vec<String>> {
        let lowered = pattern.to_lowercase();
        if lowered == "them" {
            return Ok(self.keys.to_vec());
        }
        let keys: Vec<String> = if let Some(prefix) = lowered.strip_suffix('*') {
            self.keys
                .iter()
                .filter(|key| key.to_lowercase().starts_with(prefix))
                .cloned()
                .collect()
        } else {
            self.keys
                .iter()
                .filter(|key| key.to_lowercase() == lowered)
                .cloned()
                .collect()
        };
        if keys.is_empty() {
            return Err(AppError::bad_request(format!(
                "el condition Sigma referencia selecciones inexistentes: {pattern}"
            )));
        }
        Ok(keys)
    }

    fn parse_primary(&mut self) -> AppResult<SigmaExpr> {
        let Some(token) = self.consume() else {
            return Err(AppError::bad_request("condition Sigma incompleta"));
        };
        if token == "(" {
            let expr = self.parse_or()?;
            if self.consume().as_deref() != Some(")") {
                return Err(AppError::bad_request(
                    "paréntesis desbalanceados en condition Sigma",
                ));
            }
            return Ok(expr);
        }
        if token == ")" {
            return Err(AppError::bad_request(
                "paréntesis desbalanceados en condition Sigma",
            ));
        }
        let lower = token.to_lowercase();
        let is_quantifier =
            matches!(lower.as_str(), "all" | "any") || token.chars().all(|ch| ch.is_ascii_digit());
        if is_quantifier && self.peek_lower().as_deref() == Some("of") {
            self.consume();
            let Some(pattern) = self.consume() else {
                return Err(AppError::bad_request(
                    "cuantificador Sigma sin patrón de selección",
                ));
            };
            let keys = self.resolve_pattern(&pattern)?;
            let (mode, count) = if lower == "all" {
                ("all".to_string(), None)
            } else if lower == "any" {
                ("any".to_string(), None)
            } else {
                let count: usize = lower
                    .parse()
                    .map_err(|_| AppError::bad_request("cuantificador Sigma inválido"))?;
                if count == 0 {
                    return Err(AppError::bad_request(
                        "el cuantificador Sigma debe ser mayor que cero",
                    ));
                }
                ("count".to_string(), Some(count))
            };
            return Ok(SigmaExpr::Quantifier { mode, count, keys });
        }
        if self.keys.iter().any(|key| key == &token) {
            return Ok(SigmaExpr::Ref { name: token });
        }
        Err(AppError::bad_request(format!(
            "el condition Sigma referencia una selección inexistente: {token}"
        )))
    }
}

fn parse_condition(condition: &str, keys: &[String]) -> AppResult<SigmaExpr> {
    let tokens = tokenize_condition(condition)?;
    let mut parser = ConditionParser {
        tokens,
        pos: 0,
        keys,
    };
    let expr = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return Err(AppError::bad_request(format!(
            "token inesperado en condition Sigma: {}",
            parser.tokens[parser.pos]
        )));
    }
    Ok(expr)
}

fn parse_correlation_condition(
    correlation: &serde_yaml::Mapping,
) -> AppResult<(i64, String, Option<String>)> {
    let mut op = "gte".to_string();
    let mut threshold = 1i64;
    let mut value_field = yaml_str(correlation, "value_field")
        .or_else(|| yaml_str(correlation, "field"))
        .map(|field| map_sigma_field(&field));
    if let Some(condition) = correlation.get(serde_yaml::Value::String("condition".to_string())) {
        match condition {
            serde_yaml::Value::Number(number) => {
                threshold = number
                    .as_i64()
                    .ok_or_else(|| AppError::bad_request("condition Sigma inválida"))?;
            }
            serde_yaml::Value::Mapping(map) => {
                if let Some(field) = yaml_str(map, "field") {
                    value_field = Some(map_sigma_field(&field));
                }
                for (key, alias) in [
                    ("gte", "gte"),
                    ("gt", "gt"),
                    ("lte", "lte"),
                    ("lt", "lt"),
                    ("eq", "eq"),
                    ("equals", "eq"),
                ] {
                    if let Some(value) = map.get(serde_yaml::Value::String(key.to_string())) {
                        if let Some(number) = value.as_i64() {
                            threshold = number;
                            op = alias.to_string();
                            break;
                        }
                    }
                }
            }
            _ => return Err(AppError::bad_request("condition Sigma inválida")),
        }
    }
    if threshold < 1 {
        return Err(AppError::bad_request(
            "el umbral de correlación Sigma debe ser >= 1",
        ));
    }
    Ok((threshold, op, value_field))
}

fn parse_correlation_draft(correlation: &serde_yaml::Mapping) -> AppResult<SigmaCorrelationDraft> {
    let correlation_type = yaml_str(correlation, "type")
        .unwrap_or_else(|| "event_count".to_string())
        .to_lowercase();
    if !matches!(
        correlation_type.as_str(),
        "event_count" | "value_count" | "temporal" | "temporal_ordered"
    ) {
        return Err(AppError::bad_request(format!(
            "tipo de correlación Sigma no soportado: {correlation_type}"
        )));
    }
    let rules_value = correlation
        .get(serde_yaml::Value::String("rules".to_string()))
        .or_else(|| correlation.get(serde_yaml::Value::String("rule".to_string())));
    let rule_refs: Vec<String> = match rules_value {
        Some(serde_yaml::Value::Sequence(items)) => items
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect(),
        Some(serde_yaml::Value::String(value)) => vec![value.trim().to_string()],
        _ => Vec::new(),
    };
    if rule_refs.is_empty() || rule_refs.len() > 20 {
        return Err(AppError::bad_request(
            "correlación Sigma requiere rules (1 a 20 reglas)",
        ));
    }
    let group_by: Vec<String> = correlation
        .get(serde_yaml::Value::String("group-by".to_string()))
        .or_else(|| correlation.get(serde_yaml::Value::String("group_by".to_string())))
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .map(map_sigma_field)
                .collect()
        })
        .unwrap_or_default();
    let timespan_seconds =
        parse_timespan_seconds(&yaml_str(correlation, "timespan").unwrap_or_default())?;
    let (threshold, condition_op, value_field) = parse_correlation_condition(correlation)?;
    if correlation_type == "value_count" && value_field.is_none() {
        return Err(AppError::bad_request(
            "correlación value_count requiere value_field o condition.field",
        ));
    }
    Ok(SigmaCorrelationDraft {
        correlation_type,
        rule_refs,
        group_by,
        value_field,
        timespan_seconds,
        threshold,
        condition_op,
    })
}

pub fn parse_sigma_documents(raw_yaml: &str) -> AppResult<Vec<SigmaDocument>> {
    let mut documents = Vec::new();
    for document in serde_yaml::Deserializer::from_str(raw_yaml) {
        let value = serde_yaml::Value::deserialize(document)
            .map_err(|_| AppError::bad_request("YAML Sigma inválido"))?;
        let Some(mapping) = value.as_mapping() else {
            continue;
        };
        let title = yaml_str(mapping, "title")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "Regla Sigma importada".to_string());
        if title.chars().count() > 120 {
            return Err(AppError::bad_request("title Sigma demasiado largo"));
        }
        let level = yaml_str(mapping, "level");
        let severity = map_sigma_severity(level.as_deref()).to_string();
        let mitre = sigma_mitre(mapping);
        let event_type = sigma_event_type(mapping);
        let yaml_id = yaml_str(mapping, "id").filter(|value| !value.is_empty());

        if let Some(correlation) = mapping
            .get(serde_yaml::Value::String("correlation".to_string()))
            .and_then(serde_yaml::Value::as_mapping)
        {
            documents.push(SigmaDocument {
                title,
                yaml_id,
                severity,
                mitre,
                event_type,
                detection: None,
                correlation: Some(parse_correlation_draft(correlation)?),
            });
            continue;
        }

        let Some(detection) = mapping
            .get(serde_yaml::Value::String("detection".to_string()))
            .and_then(serde_yaml::Value::as_mapping)
        else {
            continue;
        };
        let selections = parse_sigma_selections(detection);
        if selections.is_empty() {
            continue;
        }
        let keys: Vec<String> = selections.keys().cloned().collect();
        let condition = yaml_str(detection, "condition").unwrap_or_else(|| {
            keys.iter()
                .find(|key| !key.to_lowercase().starts_with("filter"))
                .cloned()
                .unwrap_or_else(|| keys.first().cloned().unwrap_or_default())
        });
        let expression = parse_condition(&condition, &keys)?;
        documents.push(SigmaDocument {
            title,
            yaml_id,
            severity,
            mitre,
            event_type: event_type.clone(),
            detection: Some(SigmaRuleSpec {
                kind: "detection".to_string(),
                event_type,
                selections,
                expression,
            }),
            correlation: None,
        });
    }
    Ok(documents)
}

pub fn evaluate_rule(spec: &SigmaRuleSpec, event: &TelemetryInput) -> bool {
    if !spec.event_type.is_empty() && !spec.event_type.eq_ignore_ascii_case(&event.event_type) {
        return false;
    }
    eval_expr(&spec.expression, &spec.selections, event)
}

fn eval_expr(
    expr: &SigmaExpr,
    selections: &BTreeMap<String, SigmaSelection>,
    event: &TelemetryInput,
) -> bool {
    match expr {
        SigmaExpr::Ref { name } => selection_matches(selections.get(name), event),
        SigmaExpr::Not { expr } => !eval_expr(expr, selections, event),
        SigmaExpr::And { left, right } => {
            eval_expr(left, selections, event) && eval_expr(right, selections, event)
        }
        SigmaExpr::Or { left, right } => {
            eval_expr(left, selections, event) || eval_expr(right, selections, event)
        }
        SigmaExpr::Quantifier { mode, count, keys } => {
            let matched: Vec<bool> = keys
                .iter()
                .map(|key| selection_matches(selections.get(key), event))
                .collect();
            match mode.as_str() {
                "all" => !matched.is_empty() && matched.iter().all(|value| *value),
                "any" => matched.iter().any(|value| *value),
                "count" => matched.iter().filter(|value| **value).count() >= count.unwrap_or(1),
                _ => false,
            }
        }
    }
}

fn ipv4_in_cidr(actual: std::net::Ipv4Addr, cidr: &str) -> bool {
    let Some((network, prefix)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(network) = network.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(actual) & mask) == (u32::from(network) & mask)
}

fn ipv6_in_cidr(actual: std::net::Ipv6Addr, cidr: &str) -> bool {
    let Some((network, prefix)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(network) = network.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    if prefix > 128 {
        return false;
    }
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(actual) & mask) == (u128::from(network) & mask)
}

pub(crate) fn cidr_matches(actual: &str, cidr: &str) -> bool {
    match actual.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(addr)) => ipv4_in_cidr(addr, cidr),
        Ok(std::net::IpAddr::V6(addr)) => ipv6_in_cidr(addr, cidr),
        Err(_) => false,
    }
}

fn wide_variants(value: &str) -> Vec<String> {
    let utf16: Vec<u16> = value.encode_utf16().collect();
    let raw: String = utf16
        .iter()
        .flat_map(|unit| unit.to_le_bytes())
        .map(char::from)
        .collect();
    let escaped: String = utf16
        .iter()
        .map(|unit| format!("\\u{:04x}", unit))
        .collect();
    vec![raw, escaped]
}

fn candidate_values(condition: &SigmaCondition, value: &str) -> Vec<String> {
    let has = |name: &str| {
        condition
            .modifiers
            .iter()
            .any(|modifier| modifier.eq_ignore_ascii_case(name))
    };
    let wide = has("wide");
    let base64 = has("base64");
    let base64offset = has("base64offset");

    let base_value = if base64 || base64offset {
        let bytes: Vec<u8> = if wide {
            value
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect()
        } else {
            value.as_bytes().to_vec()
        };
        if base64offset {
            let mut variants = Vec::new();
            for offset in 0..3usize {
                let mut prefixed = vec![0u8; offset];
                prefixed.extend_from_slice(&bytes);
                let encoded = base64::engine::general_purpose::STANDARD.encode(prefixed);
                let mut variant = if offset == 0 {
                    encoded
                } else {
                    encoded.get(4..).unwrap_or("").to_string()
                };
                while variant.ends_with('=') {
                    variant.pop();
                }
                if !variant.is_empty() {
                    variants.push(variant);
                }
            }
            variants
        } else {
            let mut encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
            while encoded.ends_with('=') {
                encoded.pop();
            }
            vec![encoded]
        }
    } else {
        vec![value.to_string()]
    };

    if wide && !(base64 || base64offset) {
        let mut variants = Vec::new();
        for candidate in base_value {
            variants.extend(wide_variants(&candidate));
        }
        variants
    } else {
        base_value
    }
}

fn condition_value_matches(condition: &SigmaCondition, actual: &str, value: &str) -> bool {
    if condition
        .modifiers
        .iter()
        .any(|modifier| modifier.eq_ignore_ascii_case("cidr"))
        || condition.operator == "cidr"
    {
        return cidr_matches(actual, value);
    }
    candidate_values(condition, value)
        .iter()
        .any(|candidate| rule_matches(&condition.operator, actual, candidate))
}

fn selection_matches(selection: Option<&SigmaSelection>, event: &TelemetryInput) -> bool {
    let Some(groups) = selection else {
        return false;
    };
    groups.iter().any(|group| {
        group.iter().all(|condition| {
            let actual = event_field(event, &condition.field);
            if condition.match_all {
                condition
                    .values
                    .iter()
                    .all(|value| condition_value_matches(condition, &actual, value))
            } else {
                condition
                    .values
                    .iter()
                    .any(|value| condition_value_matches(condition, &actual, value))
            }
        })
    })
}

fn compare_count(value: i64, op: &str, threshold: i64) -> bool {
    match op {
        "gt" => value > threshold,
        "lte" => value <= threshold,
        "lt" => value < threshold,
        "eq" => value == threshold,
        _ => value >= threshold,
    }
}

fn same_group(spec: &SigmaCorrelationSpec, left: &TelemetryInput, right: &TelemetryInput) -> bool {
    spec.group_by
        .iter()
        .all(|field| event_field(left, field) == event_field(right, field))
}

/// Evalúa una regla de correlación sobre eventos recientes (orden ascendente
/// por fecha) que ya incluyen el evento actual. El llamador debe invocarla
/// solo cuando el evento actual coincida con alguna de las reglas base.
pub fn correlation_matches(
    spec: &SigmaCorrelationSpec,
    base_rules: &HashMap<String, SigmaRuleSpec>,
    current_event: &TelemetryInput,
    recent_events: &[(DateTime<Utc>, TelemetryInput)],
) -> bool {
    let grouped: Vec<&TelemetryInput> = recent_events
        .iter()
        .filter(|(_, event)| same_group(spec, event, current_event))
        .map(|(_, event)| event)
        .collect();
    match spec.correlation_type.as_str() {
        "event_count" => {
            let count = grouped
                .iter()
                .filter(|event| {
                    spec.rule_ids.iter().any(|rule_id| {
                        base_rules
                            .get(rule_id)
                            .is_some_and(|rule| evaluate_rule(rule, event))
                    })
                })
                .count() as i64;
            compare_count(count, &spec.condition_op, spec.threshold)
        }
        "value_count" => {
            let Some(value_field) = spec.value_field.as_deref() else {
                return false;
            };
            let mut values: HashSet<String> = HashSet::new();
            for event in grouped {
                let matched = spec.rule_ids.iter().any(|rule_id| {
                    base_rules
                        .get(rule_id)
                        .is_some_and(|rule| evaluate_rule(rule, event))
                });
                if matched {
                    let value = event_field(event, value_field);
                    if !value.is_empty() {
                        values.insert(value);
                    }
                }
            }
            compare_count(values.len() as i64, &spec.condition_op, spec.threshold)
        }
        "temporal" => spec.rule_ids.iter().all(|rule_id| {
            base_rules
                .get(rule_id)
                .is_some_and(|rule| grouped.iter().any(|event| evaluate_rule(rule, event)))
        }),
        "temporal_ordered" => {
            let mut cursor = 0usize;
            for rule_id in &spec.rule_ids {
                let Some(rule) = base_rules.get(rule_id) else {
                    return false;
                };
                let Some(offset) = recent_events
                    .iter()
                    .enumerate()
                    .skip(cursor)
                    .find(|(_, (_, event))| {
                        same_group(spec, event, current_event) && evaluate_rule(rule, event)
                    })
                    .map(|(index, _)| index)
                else {
                    return false;
                };
                cursor = offset + 1;
            }
            true
        }
        _ => false,
    }
}

pub fn parse_rule_spec(sigma: &Value) -> Option<SigmaRuleSpec> {
    if sigma.get("kind").and_then(Value::as_str) == Some("correlation") {
        return None;
    }
    serde_json::from_value::<SigmaRuleSpec>(sigma.clone()).ok()
}

pub fn parse_correlation_spec(sigma: &Value) -> Option<SigmaCorrelationSpec> {
    if sigma.get("kind").and_then(Value::as_str) != Some("correlation") {
        return None;
    }
    serde_json::from_value::<SigmaCorrelationSpec>(sigma.clone()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sigma_modifiers_cidr_base64_wide_match() {
        let yaml = "title: Wide\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|wide|contains: 'EvilPayloadXYZ'\n  condition: selection\n";
        let docs = parse_sigma_documents(yaml).unwrap();
        let spec = docs[0].detection.as_ref().unwrap();
        let event = TelemetryInput {
            asset_id: None,
            event_type: "process_start".to_string(),
            process_name: String::new(),
            command_line: "cmd \\u0045\\u0076\\u0069\\u006c\\u0050\\u0061\\u0079\\u006c\\u006f\\u0061\\u0064\\u0058\\u0059\\u005a".to_string(),
            source_ip: String::new(),
            dest_ip: String::new(),
            file_hash: String::new(),
            file_path: String::new(),
            user_name: String::new(),
            severity: "media".to_string(),
            raw: json!({}),
        };
        assert!(evaluate_rule(spec, &event));
    }
}
