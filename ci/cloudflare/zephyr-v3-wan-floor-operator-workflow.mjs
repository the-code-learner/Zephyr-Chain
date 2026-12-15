// Private management API Workflow, never bind to GitHub-facing controller.
import {WorkflowEntrypoint} from 'cloudflare:workers';
import {runOperatorWorkflow} from './zephyr-v3-wan-floor-operator-control.mjs';
export class ZephyrV3OperatorControl extends WorkflowEntrypoint {
  async run(event,step){return runOperatorWorkflow(this.env,event,step);}
}
export default {async fetch(){return new Response(null,{status:404});}};
