# Layer 2 · V4 investigation contract

The LangGraph loop plans a read-only action, records an observation and validates any proposal. The planner can pick the order of four tools. Early final answers are deferred until catalog and baseline have been attempted. A failed observation is never successful evidence. All system-forced actions appear in the trace.

The model sees a limited event view and per-investigation observation IDs. E0 identifies the event. The model has no numeric score and the graph cannot finish from score thresholds alone. The code retains a heuristic risk index in [0,1] and the legacy confidence alias. The value is not a probability. The proposal requires both hypotheses, supporting and contradicting IDs, missing evidence, uncertainty, verdict and a short justification. See src/layer2/state.py for the Pydantic contract. Private model deliberation is not requested.

The gate can accept or abstain. It checks ID membership, overlapping lists, required tools, unsuccessful lookups, a meaningful cited observation, opposing support, high uncertainty, missing evidence, truncation and severe risk conflicts. These checks cannot prove semantic entailment. Disagreement or missing support yields investigate. A repeated action, ten steps, two invalid replies or a soft 120-second limit cannot synthesize a binary verdict. In-flight synchronous calls can finish after the budget. A provider failure yields error with a null score. Only read-only tools are registered.

Cases enter SQLite through the webhook. Direct CLI and offline comparisons do not write production verdicts. The V3 loop under scripts/reference is an evaluation baseline using shared tools. It has no production routing. Accuracy targets require separate live measurements on held-out data.
