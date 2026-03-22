// zt-context-drift-validator.h

/*
Authors: Rahul R, Dr. Subbulakshmi T, Arun Santhosh R A
Github id: Rahul2671
VIT Chennai, India
*/


/* 
The below code does the following:
Even after a node is authenticated and authorized successfully,
its access should NOT remain permanent. The node's operational
context is continuously monitored. If the context drifts too much
from the baseline captured during handshake, trust is gradually
reduced and access is revoked.
*/


#ifndef ZT_CONTEXT_DRIFT_VALIDATOR_H
#define ZT_CONTEXT_DRIFT_VALIDATOR_H

#include <map>
#include <set>
#include <cstdint>

#include "zt-policy-engine.h"   // MUST be here, before namespace

namespace ns3 {

/**
 * ============================================================
 * // Zero Trust Context Drift Validator
 * ============================================================
 */

/**
 * ============================================================
 * CLASS: ContextAttributeStore
 * ============================================================
 */
 
 // Stores baseline and runtime context of nodes

class ContextAttributeStore
{
public:
  /**
 * \brief Initializes baseline context and trust for a node.
 * Captures initial conditions for future drift comparison.
 */
  void StoreBaseline(uint32_t nodeId,
                     double timeOfDay,
                     double congestion,
                     uint32_t proximity);
                     
  /**
 * \brief Updates current runtime context of a node.
 * Reflects dynamic changes in environment and behavior.
 */
  void UpdateCurrentContext(uint32_t nodeId,
                            double timeOfDay,
                            double congestion,
                            uint32_t proximity);
                            
  /**
 * \brief Computes weighted drift from baseline context.
 * Measures deviation using time, congestion, and proximity.
 */
  double CalculateDrift(uint32_t nodeId,
                      double wt,
                      double wc,
                      double wp) const;
                      
  /**
 * \brief Updates trust score based on calculated drift.
 * Applies exponential decay to reduce trust over time.
 */
  void UpdateTrust(uint32_t nodeId,
                   double drift,
                   double lambda);
                   
  /**
 * \brief Retrieves the current trust score of a node.
 * Returns zero if the node is not present.
 */
  double GetTrust(uint32_t nodeId) const;

private:

  std::map<uint32_t, double> baselineTime;
  std::map<uint32_t, double> baselineCongestion;
  std::map<uint32_t, uint32_t> baselineProximity;

  std::map<uint32_t, double> currentTime;
  std::map<uint32_t, double> currentCongestion;
  std::map<uint32_t, uint32_t> currentProximity;

  std::map<uint32_t, double> trustScore;
};


/**
 * ============================================================
 * CLASS: PeriodicRevalidator
 * ============================================================
 */
 
 // Periodically evaluates node trust and revokes low-trust compromised nodes
 
/**
 * \brief Initializes validator with policy engine and context store.
 * Connects trust evaluation with access control logic.
 */
class PeriodicRevalidator
{
public:

  PeriodicRevalidator(ZtPolicyEngine* policy,
                      ContextAttributeStore* store);
  /**
 * \brief Sets weights and thresholds for drift evaluation.
 * Defines sensitivity and revocation conditions.
 */
  void SetParameters(double wt,
                     double wc,
                     double wp,
                     double lambda,
                     double threshold);
                     
  /**
 * \brief Adds a node to active monitoring list.
 * Ensures inclusion in periodic trust validation.
 */
  void AddActiveNode(uint32_t nodeId);
  
  /**
 * \brief Performs periodic trust evaluation of active nodes.
 * Revokes access when trust falls below threshold.
 */
  void Revalidate();

private:

  ZtPolicyEngine* m_policy;
  ContextAttributeStore* m_store;
  // Non-owning pointers (lifetime managed externally)

  std::set<uint32_t> activeNodes;

  double WT = 0.0;
  double WC = 0.0;
  double WP = 0.0;
  double LAMBDA = 0.0;
  double TRUST_THRESHOLD = 0.0;
};

} // namespace ns3

#endif // ZT_CONTEXT_DRIFT_VALIDATOR_H

