"""
src/dev2_sast/semantic_analyst.py
=================================
LangChain + Gemini 1.5 Pro component for generating dual-explanations.
"""
import os
import json
from typing import Dict, Any, List

# Gracefully handle missing langchain so pipeline still works
try:
    from langchain_google_genai import ChatGoogleGenerativeAI
    from langchain_core.prompts import PromptTemplate
    from langchain_core.output_parsers import JsonOutputParser
    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

def generate_explanations(finding: Dict[str, Any]) -> Dict[str, Any]:
    """
    Takes a raw finding from AST/Regex/Semgrep/OSV and uses an LLM to generate
    developer explanations, business impact, attack scenarios, and breach costs.
    """
    fallback_semantic = {
        "developer_explanation": f"Pipeline detected a potential {finding.get('type')} vulnerability.",
        "business_explanation": "Potential disruption of business continuity or data breach.",
        "attack_scenario": "Adversary exploiting unvalidated input or exposed credentials.",
        "estimated_breach_cost": "Unknown without semantic evaluation"
    }

    if not LANGCHAIN_AVAILABLE or not os.environ.get("GEMINI_API_KEY"):
        return fallback_semantic

    try:
        # We explicitly request Gemini 1.5 Pro per the specific prompt instructions
        llm = ChatGoogleGenerativeAI(model="gemini-1.5-pro", temperature=0.2)
        
        parser = JsonOutputParser()
        
        prompt = PromptTemplate(
            template="""You are a Principal Application Security Architect. Below is a vulnerability found in our codebase.
            
Vulnerability: {type}
CWE: {cwe}
Severity: {severity}
Snippet: {snippet}

Provide a deep-dive analysis matching the required JSON format exactly. Ensure explanations are concrete.

{format_instructions}""",
            input_variables=["type", "cwe", "severity", "snippet"],
            partial_variables={"format_instructions": parser.get_format_instructions()}
        )
        
        chain = prompt | llm | parser
        
        res = chain.invoke({
            "type": finding.get("type", "UNKNOWN"),
            "cwe": finding.get("cwe", "UNKNOWN"),
            "severity": finding.get("severity", "UNKNOWN"),
            "snippet": finding.get("snippet", "No context")
        })
        
        # Ensure mapping to specific keys requested by the prompt
        return {
            "developer_explanation": res.get("developer_explanation", fallback_semantic["developer_explanation"]),
            "business_explanation": res.get("business_explanation", fallback_semantic["business_explanation"]),
            "attack_scenario": res.get("attack_scenario", fallback_semantic["attack_scenario"]),
            "estimated_breach_cost": res.get("estimated_breach_cost", fallback_semantic["estimated_breach_cost"])
        }
        
    except Exception as e:
        # Fault isolation
        fallback_semantic["developer_explanation"] = f"LLM Generation Failed: {str(e)}"
        return fallback_semantic

def batch_analyze(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Runs the semantic analyst over all findings, appending 'semantic' to each dict."""
    for finding in findings:
        finding["semantic"] = generate_explanations(finding)
    return findings
