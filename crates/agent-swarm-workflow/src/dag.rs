//! Task-decomposition DAG with fail-closed validation, backed by `petgraph`.

use std::collections::{HashMap, HashSet};

use agent_swarm_core::DEFAULT_MAX_NESTED_SPAWN_DEPTH;
use petgraph::Direction;
use petgraph::algo::{is_cyclic_directed, toposort};
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Result, WorkflowError};

/// One unit of work inside a decomposed plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagTaskSpec {
    /// Globally unique task id.
    pub task_id: String,
    /// Plan this task belongs to; must equal the owning [`TaskDag::plan_id`].
    pub parent_plan_id: String,
    /// Short human-readable title.
    pub title: String,
    /// Longer description of the work.
    #[serde(default)]
    pub description: String,
    /// Scheduling priority; higher values are claimed first.
    #[serde(default)]
    pub priority: u8,
    /// Ids of tasks that must complete before this one may start.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Opaque task payload handed to the executing agent.
    #[serde(default)]
    pub payload: Value,
    /// Optional role an agent must hold to claim this task.
    #[serde(default)]
    pub required_role: Option<String>,
    /// Nested worker spawn depth (`0` = root; capped at [`DEFAULT_MAX_NESTED_SPAWN_DEPTH`] = `4`).
    #[serde(default)]
    pub spawn_depth: u32,
}

impl DagTaskSpec {
    /// Creates a spec with default priority, no dependencies and a null payload.
    pub fn new(task_id: impl Into<String>, parent_plan_id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            task_id: task_id.into(),
            parent_plan_id: parent_plan_id.into(),
            title: title.into(),
            description: String::new(),
            priority: 0,
            dependencies: Vec::new(),
            payload: Value::Null,
            required_role: None,
            spawn_depth: 0,
        }
    }

    /// Sets the nested spawn depth (`<= DEFAULT_MAX_NESTED_SPAWN_DEPTH`).
    pub fn with_spawn_depth(mut self, depth: u32) -> Self {
        self.spawn_depth = depth;
        self
    }

    /// Sets the dependency list.
    pub fn with_dependencies<I, S>(mut self, deps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.dependencies = deps.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the scheduling priority (higher is claimed first).
    pub fn with_priority(mut self, priority: u8) -> Self {
        self.priority = priority;
        self
    }

    /// Sets the opaque payload.
    pub fn with_payload(mut self, payload: Value) -> Self {
        self.payload = payload;
        self
    }

    /// Restricts the task to agents holding `role`.
    pub fn with_required_role(mut self, role: impl Into<String>) -> Self {
        self.required_role = Some(role.into());
        self
    }
}

#[derive(Serialize, Deserialize)]
struct TaskDagWire {
    plan_id: String,
    tasks: Vec<DagTaskSpec>,
}

impl From<TaskDagWire> for TaskDag {
    fn from(wire: TaskDagWire) -> Self {
        let mut dag = TaskDag::new(wire.plan_id);
        for task in wire.tasks {
            dag.add_task(task);
        }
        dag
    }
}

impl From<TaskDag> for TaskDagWire {
    fn from(dag: TaskDag) -> Self {
        let (tasks, _) = dag.graph.into_nodes_edges();
        TaskDagWire { plan_id: dag.plan_id, tasks: tasks.into_iter().map(|n| n.weight).collect() }
    }
}

/// A directed acyclic graph of [`DagTaskSpec`]s; edges point from a dependency to its dependent.
///
/// Construction is permissive so malformed plans can be represented and reported;
/// call [`TaskDag::validate`] before executing anything (the queue store does so).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "TaskDagWire", into = "TaskDagWire")]
pub struct TaskDag {
    plan_id: String,
    graph: DiGraph<DagTaskSpec, ()>,
    index: HashMap<String, NodeIndex>,
    pending_dependents: HashMap<String, Vec<NodeIndex>>,
}

impl TaskDag {
    /// Creates an empty DAG for `plan_id`.
    pub fn new(plan_id: impl Into<String>) -> Self {
        Self {
            plan_id: plan_id.into(),
            graph: DiGraph::new(),
            index: HashMap::new(),
            pending_dependents: HashMap::new(),
        }
    }

    /// Plan id this DAG belongs to.
    pub fn plan_id(&self) -> &str {
        &self.plan_id
    }

    /// Number of tasks (including duplicates, which `validate` rejects).
    pub fn len(&self) -> usize {
        self.graph.node_count()
    }

    /// Whether the DAG has no tasks.
    pub fn is_empty(&self) -> bool {
        self.graph.node_count() == 0
    }

    /// Iterates over tasks in insertion order.
    pub fn tasks(&self) -> impl Iterator<Item = &DagTaskSpec> {
        self.graph.node_weights()
    }

    /// Looks up a task by id.
    pub fn task(&self, task_id: &str) -> Option<&DagTaskSpec> {
        self.index.get(task_id).map(|i| &self.graph[*i])
    }

    /// Adds a task. Never fails: duplicates, dangling dependencies and cycles are
    /// reported by [`TaskDag::validate`].
    pub fn add_task(&mut self, spec: DagTaskSpec) -> &mut Self {
        let id = spec.task_id.clone();
        let deps: HashSet<String> = spec.dependencies.iter().cloned().collect();
        let node = self.graph.add_node(spec);
        if self.index.contains_key(&id) {
            return self; // duplicate id: keep the first node indexed, validate() rejects.
        }
        self.index.insert(id.clone(), node);
        for dep in deps {
            if let Some(&from) = self.index.get(&dep) {
                self.graph.add_edge(from, node, ());
            } else {
                self.pending_dependents.entry(dep).or_default().push(node);
            }
        }
        if let Some(dependents) = self.pending_dependents.remove(&id) {
            for to in dependents {
                if to != node && self.graph.find_edge(node, to).is_none() {
                    self.graph.add_edge(node, to, ());
                }
            }
        }
        self
    }

    /// Fail-closed validation: rejects empty plans, empty ids, plan-id mismatches,
    /// duplicate ids, self-edges, missing dependency ids and cycles.
    pub fn validate(&self) -> Result<()> {
        let bad = |msg: String| Err(WorkflowError::InvalidDag(msg));
        if self.plan_id.trim().is_empty() {
            return bad("plan_id must not be empty".into());
        }
        if self.is_empty() {
            return bad(format!("plan {} has no tasks", self.plan_id));
        }
        let mut seen = HashSet::new();
        for spec in self.tasks() {
            if spec.task_id.trim().is_empty() {
                return bad("task_id must not be empty".into());
            }
            if spec.parent_plan_id != self.plan_id {
                return bad(format!(
                    "task {} belongs to plan {}, expected {}",
                    spec.task_id, spec.parent_plan_id, self.plan_id
                ));
            }
            if !seen.insert(spec.task_id.as_str()) {
                return bad(format!("duplicate task id {}", spec.task_id));
            }
            if spec.spawn_depth > DEFAULT_MAX_NESTED_SPAWN_DEPTH {
                return bad(format!(
                    "task {} spawn_depth {} exceeds nested depth cap {}",
                    spec.task_id, spec.spawn_depth, DEFAULT_MAX_NESTED_SPAWN_DEPTH
                ));
            }
        }
        for spec in self.tasks() {
            for dep in &spec.dependencies {
                if dep == &spec.task_id {
                    return bad(format!("task {} depends on itself", spec.task_id));
                }
                if !self.index.contains_key(dep) {
                    return bad(format!("task {} depends on missing task {}", spec.task_id, dep));
                }
            }
        }
        if is_cyclic_directed(&self.graph) {
            let at =
                toposort(&self.graph, None).err().map(|c| self.graph[c.node_id()].task_id.clone()).unwrap_or_default();
            return bad(format!("dependency cycle detected involving task {at}"));
        }
        Ok(())
    }

    /// Task ids ordered so every task appears after all of its dependencies.
    pub fn topological_order(&self) -> Result<Vec<String>> {
        self.validate()?;
        let order =
            toposort(&self.graph, None).map_err(|_| WorkflowError::InvalidDag("dependency cycle detected".into()))?;
        Ok(order.into_iter().map(|n| self.graph[n].task_id.clone()).collect())
    }

    /// Tasks not yet completed whose dependencies are all in `completed`,
    /// ordered by priority (descending) then task id.
    pub fn ready_tasks(&self, completed: &HashSet<String>) -> Vec<&DagTaskSpec> {
        let mut ready: Vec<&DagTaskSpec> = self
            .tasks()
            .filter(|t| !completed.contains(&t.task_id))
            .filter(|t| t.dependencies.iter().all(|d| completed.contains(d)))
            .collect();
        ready.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.task_id.cmp(&b.task_id)));
        ready
    }

    /// Direct dependencies of `task_id` (the tasks it is blocked by), sorted.
    pub fn blocked_by(&self, task_id: &str) -> Vec<String> {
        let Some(&node) = self.index.get(task_id) else {
            return Vec::new();
        };
        let mut ids: Vec<String> =
            self.graph.neighbors_directed(node, Direction::Incoming).map(|n| self.graph[n].task_id.clone()).collect();
        ids.sort();
        ids
    }

    /// Dependencies of `task_id` that are not yet in `completed`, sorted.
    pub fn unmet_dependencies(&self, task_id: &str, completed: &HashSet<String>) -> Vec<String> {
        let mut ids = self.blocked_by(task_id);
        ids.retain(|d| !completed.contains(d));
        ids
    }

    /// Direct dependents of `task_id` (tasks it unblocks), sorted.
    pub fn dependents(&self, task_id: &str) -> Vec<String> {
        let Some(&node) = self.index.get(task_id) else {
            return Vec::new();
        };
        let mut ids: Vec<String> =
            self.graph.neighbors_directed(node, Direction::Outgoing).map(|n| self.graph[n].task_id.clone()).collect();
        ids.sort();
        ids
    }
}
