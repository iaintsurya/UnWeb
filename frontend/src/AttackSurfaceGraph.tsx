import {useMemo,useRef,useState} from "react";
import type {PointerEvent as ReactPointerEvent,WheelEvent as ReactWheelEvent} from "react";
import {CircleAlert,Link2,Search,TriangleAlert} from "lucide-react";
import type {AttackSurfaceEdge,AttackSurfaceGraph,AttackSurfaceNode,AttackSurfaceNodeKind} from "./types";

const KIND_COLOURS:Record<AttackSurfaceNodeKind,string>={
  target:"#f59e0b",
  scan:"#38bdf8",
  repository:"#a78bfa",
  dependency:"#34d399",
  finding:"#fb7185",
  host:"#22d3ee",
  application:"#f472b6",
};

const KIND_LABELS:Record<AttackSurfaceNodeKind,string>={
  target:"Verified target",
  scan:"Website scan",
  repository:"Repository",
  dependency:"Dependency",
  finding:"Finding",
  host:"Host",
  application:"Application",
};

const SEVERITY_COLOURS:Record<string,string>={
  critical:"#f43f5e",
  high:"#fb7185",
  medium:"#fbbf24",
  low:"#4ade80",
  info:"#60a5fa",
};

type Positioned=AttackSurfaceNode&{x:number;y:number};

function severityOf(node:AttackSurfaceNode):string{
  const value=node.attributes?.severity;
  return typeof value==="string"?value:"";
}

function nodeColour(node:AttackSurfaceNode):string{
  if(node.kind==="finding"){
    return SEVERITY_COLOURS[severityOf(node)]??KIND_COLOURS.finding;
  }
  return KIND_COLOURS[node.kind]??"#94a3b8";
}

function layout(nodes:AttackSurfaceNode[],width:number,height:number):Positioned[]{
  if(nodes.length===0)return [];
  // Group the nodes by kind in concentric rings so related nodes sit together.
  const groups=new Map<AttackSurfaceNodeKind,AttackSurfaceNode[]>();
  for(const node of nodes){
    const bucket=groups.get(node.kind);
    if(bucket){bucket.push(node);}
    else{groups.set(node.kind,[node]);}
  }
  const kinds=[...groups.keys()];
  const centreX=width/2;
  const centreY=height/2;
  const radius=Math.max(90,Math.min(width,height)/2-70);
  const positioned:Positioned[]=[];
  kinds.forEach((kind,kindIndex)=>{
    const bucket=groups.get(kind)??[];
    const kindAngle=(kindIndex/kinds.length)*Math.PI*2;
    const kindRadius=bucket.length>6?radius:radius*0.62;
    const kindX=centreX+Math.cos(kindAngle)*kindRadius;
    const kindY=centreY+Math.sin(kindAngle)*kindRadius;
    bucket.forEach((node,index)=>{
      const spread=bucket.length>1?(index/(bucket.length-1)-0.5):0;
      const localRadius=Math.min(70,kindRadius*0.55);
      positioned.push({
        ...node,
        x:kindX+Math.cos(kindAngle+Math.PI/2)*spread*localRadius*2,
        y:kindY+Math.sin(kindAngle+Math.PI/2)*spread*localRadius*2,
      });
    });
  });
  return positioned;
}

export default function AttackSurfaceGraphView({graph}:{graph:AttackSurfaceGraph}){
  const svgRef=useRef<SVGSVGElement|null>(null);
  const [zoom,setZoom]=useState(1);
  const [pan,setPan]=useState({x:0,y:0});
  const [dragging,setDragging]=useState(false);
  const dragOrigin=useRef({x:0,y:0,panX:0,panY:0});
  const [query,setQuery]=useState("");
  const [hiddenKinds,setHiddenKinds]=useState<AttackSurfaceNodeKind[]>([]);
  const [selectedId,setSelectedId]=useState<string|null>(null);
  const [confirmedOnly,setConfirmedOnly]=useState(false);

  const width=920;
  const height=560;

  const visibleNodes=useMemo(()=>{
    const needle=query.trim().toLowerCase();
    return graph.nodes.filter(node=>{
      if(hiddenKinds.includes(node.kind))return false;
      if(!needle)return true;
      return node.label.toLowerCase().includes(needle)||node.kind.includes(needle);
    });
  },[graph.nodes,hiddenKinds,query]);

  const visibleIds=useMemo(()=>new Set(visibleNodes.map(node=>node.id)),[visibleNodes]);

  const visibleEdges=useMemo(()=>{
    return graph.edges.filter(edge=>{
      if(!visibleIds.has(edge.source)||!visibleIds.has(edge.target))return false;
      if(confirmedOnly&&edge.confidence!=="confirmed")return false;
      return true;
    });
  },[graph.edges,visibleIds,confirmedOnly]);

  const positioned=useMemo(()=>layout(visibleNodes,width,height),[visibleNodes]);
  const positions=useMemo(()=>{
    const map=new Map<string,Positioned>();
    for(const node of positioned){map.set(node.id,node);}
    return map;
  },[positioned]);

  const selected=selectedId?positions.get(selectedId)??null:null;
  const selectedEdges=selectedId?visibleEdges.filter(edge=>edge.source===selectedId||edge.target===selectedId):[];

  const kindsInGraph=useMemo(()=>{
    const kinds=new Set<AttackSurfaceNodeKind>();
    for(const node of graph.nodes){kinds.add(node.kind);}
    return [...kinds].sort();
  },[graph.nodes]);

  function onWheel(event:ReactWheelEvent<SVGSVGElement>){
    event.preventDefault();
    const factor=event.deltaY<0?1.12:0.89;
    setZoom(previous=>Math.min(3,Math.max(0.35,previous*factor)));
  }

  function onPointerDown(event:ReactPointerEvent<SVGSVGElement>){
    if((event.target as Element).tagName==="circle")return;
    setDragging(true);
    dragOrigin.current={x:event.clientX,y:event.clientY,panX:pan.x,panY:pan.y};
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function onPointerMove(event:ReactPointerEvent<SVGSVGElement>){
    if(!dragging)return;
    setPan({
      x:dragOrigin.current.panX+(event.clientX-dragOrigin.current.x),
      y:dragOrigin.current.panY+(event.clientY-dragOrigin.current.y),
    });
  }

  function onPointerUp(event:ReactPointerEvent<SVGSVGElement>){
    setDragging(false);
    if(event.currentTarget.hasPointerCapture(event.pointerId)){
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
  }

  function toggleKind(kind:AttackSurfaceNodeKind){
    setHiddenKinds(previous=>previous.includes(kind)?previous.filter(item=>item!==kind):[...previous,kind]);
  }

  function resetView(){
    setZoom(1);
    setPan({x:0,y:0});
    setSelectedId(null);
  }

  if(graph.nodes.length===0){
    return (
      <div className="panel" data-testid="attack-surface-empty">
        <h3>Attack surface</h3>
        <p className="muted">
          No attack surface data is available yet. Run a website scan, analyse a repository or verify a
          target to build the graph.
        </p>
      </div>
    );
  }

  return (
    <div className="panel" data-testid="attack-surface">
      <div className="graph-toolbar">
        <h3>Attack surface intelligence</h3>
        <div className="graph-controls">
          <label className="graph-search">
            <Search size={14}/>
            <input
              aria-label="Search attack surface"
              value={query}
              onChange={event=>setQuery(event.target.value)}
              placeholder="Search nodes…"
            />
          </label>
          <label className="graph-toggle">
            <input
              type="checkbox"
              checked={confirmedOnly}
              onChange={event=>setConfirmedOnly(event.target.checked)}
            />
            Confirmed links only
          </label>
          <button type="button" onClick={resetView}>Reset view</button>
        </div>
      </div>

      <div className="graph-filters" role="group" aria-label="Filter node kinds">
        {kindsInGraph.map(kind=>(
          <button
            key={kind}
            type="button"
            className={hiddenKinds.includes(kind)?"graph-chip graph-chip-off":"graph-chip"}
            onClick={()=>toggleKind(kind)}
            aria-pressed={!hiddenKinds.includes(kind)}
            style={{borderColor:hiddenKinds.includes(kind)?"#334155":KIND_COLOURS[kind]}}
          >
            <span className="graph-dot" style={{background:KIND_COLOURS[kind]}}/>
            {KIND_LABELS[kind]}
            <span className="graph-count">{graph.summary.nodes_by_kind[kind]??0}</span>
          </button>
        ))}
      </div>

      <svg
        ref={svgRef}
        className="graph-canvas"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Attack surface graph"
        onWheel={onWheel}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <g transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}>
          {visibleEdges.map(edge=>{
            const source=positions.get(edge.source);
            const target=positions.get(edge.target);
            if(!source||!target)return null;
            const highlighted=selectedId?edge.source===selectedId||edge.target===selectedId:false;
            return (
              <g key={`${edge.source}-${edge.target}-${edge.relationship}`}>
                <line
                  x1={source.x}
                  y1={source.y}
                  x2={target.x}
                  y2={target.y}
                  stroke={edge.confidence==="confirmed"?"#64748b":"#f59e0b"}
                  strokeWidth={highlighted?2.4:1}
                  strokeDasharray={edge.confidence==="inferred"?"5 4":undefined}
                  opacity={selectedId&&!highlighted?0.18:0.75}
                />
                {highlighted&&(
                  <text
                    x={(source.x+target.x)/2}
                    y={(source.y+target.y)/2-4}
                    className="graph-edge-label"
                    fill="#cbd5e1"
                  >
                    {edge.relationship}
                  </text>
                )}
              </g>
            );
          })}
          {positioned.map(node=>{
            const isFinding=node.kind==="finding";
            const radius=isFinding?9:13;
            const selected=selectedId===node.id;
            return (
              <g
                key={node.id}
                className="graph-node"
                onClick={event=>{
                  event.stopPropagation();
                  setSelectedId(selected?null:node.id);
                }}
                role="button"
                tabIndex={0}
                aria-label={`${KIND_LABELS[node.kind]} ${node.label}`}
                onKeyDown={event=>{
                  if(event.key==="Enter"||event.key===" "){
                    event.preventDefault();
                    setSelectedId(selected?null:node.id);
                  }
                }}
              >
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={selected?radius+4:radius}
                  fill={nodeColour(node)}
                  fillOpacity={selected?1:0.85}
                  stroke={selected?"#f8fafc":"#0f172a"}
                  strokeWidth={selected?2.5:1.5}
                />
                <text x={node.x} y={node.y+radius+12} className="graph-node-label" fill="#cbd5e1">
                  {node.label.length>26?`${node.label.slice(0,25)}…`:node.label}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      <div className="graph-summary">
        <span>{graph.summary.node_count} nodes</span>
        <span>{graph.summary.edge_count} relationships</span>
        <span>{graph.summary.confirmed_edges} confirmed</span>
        <span>{graph.summary.inferred_edges} inferred</span>
      </div>

      {selected&&(
        <div className="graph-detail" data-testid="attack-surface-detail">
          <h4>{selected.label}</h4>
          <p className="muted">{KIND_LABELS[selected.kind]}</p>
          {selected.kind==="finding"&&severityOf(selected)&&(
            <p className="graph-detail-severity" style={{color:SEVERITY_COLOURS[severityOf(selected)]}}>
              <TriangleAlert size={13}/> {severityOf(selected)} severity
            </p>
          )}
          <dl>
            {Object.entries(selected.attributes)
              .filter(([,value])=>value!==null&&value!==undefined&&value!=="")
              .slice(0,10)
              .map(([key,value])=>(
                <div key={key} className="graph-detail-row">
                  <dt>{key.replace(/_/g," ")}</dt>
                  <dd>{typeof value==="object"?JSON.stringify(value):String(value)}</dd>
                </div>
              ))}
          </dl>
          {selectedEdges.length>0&&(
            <>
              <h5>Relationships</h5>
              <ul className="graph-relations">
                {selectedEdges.map(edge=>(
                  <li key={`${edge.source}-${edge.target}-${edge.relationship}`}>
                    <Link2 size={12}/>
                    <span>{edge.relationship}</span>
                    <span className={edge.confidence==="confirmed"?"graph-confirmed":"graph-inferred"}>
                      {edge.confidence}
                    </span>
                    <span className="muted">{edge.evidence}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          {selectedEdges.length===0&&(
            <p className="muted">
              <CircleAlert size={13}/> This node has no relationships in the visible selection.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
