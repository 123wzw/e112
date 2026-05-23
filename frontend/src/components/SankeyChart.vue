<template>
  <div class="sankey-wrapper" ref="sankeyContainer">
    <div v-if="loading" class="loading">
      <div class="spinner"></div>
    </div>
    <svg v-else ref="svgRef"></svg>
    <div class="tooltip" ref="tooltipRef" style="display: none;"></div>
  </div>
</template>

<script setup>
import { ref, onMounted, watch, nextTick } from 'vue'
import * as d3 from 'd3'
import { sankey, sankeyLinkHorizontal } from 'd3-sankey'

const props = defineProps({
  data: {
    type: Object,
    default: () => ({ nodes: [], links: [] })
  },
  loading: {
    type: Boolean,
    default: false
  }
})

const sankeyContainer = ref(null)
const svgRef = ref(null)
const tooltipRef = ref(null)

const colorScale = d3.scaleOrdinal()
  .range([
    '#667eea', '#764ba2', '#f093fb', '#f5576c',
    '#4facfe', '#00f2fe', '#43e97b', '#38f9d7',
    '#fa709a', '#fee140', '#a8edea', '#fed6e3',
    '#ff9a9e', '#fecfef', '#fccb90', '#d57eeb'
  ])

function drawSankey() {
  if (!svgRef.value || !props.data || !props.data.nodes || props.data.nodes.length === 0) return

  const container = sankeyContainer.value
  const width = container.clientWidth
  const height = 500
  const margin = { top: 20, right: 150, bottom: 20, left: 20 }

  const svg = d3.select(svgRef.value)
  svg.selectAll('*').remove()
  svg.attr('viewBox', `0 0 ${width} ${height}`)

  const innerWidth = width - margin.left - margin.right
  const innerHeight = height - margin.top - margin.bottom

  const g = svg.append('g')
    .attr('transform', `translate(${margin.left},${margin.top})`)

  const graph = {
    nodes: props.data.nodes.map(d => ({ ...d })),
    links: props.data.links.map(d => ({ ...d }))
  }

  const sankeyGenerator = sankey()
    .nodeWidth(20)
    .nodePadding(15)
    .extent([[0, 0], [innerWidth, innerHeight]])

  const { nodes, links } = sankeyGenerator(graph)

  const link = g.append('g')
    .selectAll('.link')
    .data(links)
    .enter()
    .append('path')
    .attr('class', 'link')
    .attr('d', sankeyLinkHorizontal())
    .attr('stroke', d => colorScale(d.source.name))
    .attr('stroke-opacity', 0.4)
    .attr('stroke-width', d => Math.max(1, d.width))
    .attr('fill', 'none')
    .style('cursor', 'pointer')
    .on('mouseover', function(event, d) {
      d3.select(this)
        .attr('stroke-opacity', 0.7)
      
      const tooltip = d3.select(tooltipRef.value)
      tooltip
        .style('display', 'block')
        .style('left', (event.offsetX + 10) + 'px')
        .style('top', (event.offsetY - 10) + 'px')
        .html(`
          <div><strong>${d.source.name}</strong> → <strong>${d.target.name}</strong></div>
          <div>调用次数: ${d.value}</div>
        `)
    })
    .on('mouseout', function() {
      d3.select(this)
        .attr('stroke-opacity', 0.4)
      
      d3.select(tooltipRef.value).style('display', 'none')
    })

  const node = g.append('g')
    .selectAll('.node')
    .data(nodes)
    .enter()
    .append('g')
    .attr('class', 'node')
    .style('cursor', 'pointer')

  node.append('rect')
    .attr('x', d => d.x0)
    .attr('y', d => d.y0)
    .attr('height', d => Math.max(1, d.y1 - d.y0))
    .attr('width', d => d.x1 - d.x0)
    .attr('fill', d => colorScale(d.name))
    .attr('rx', 3)
    .attr('ry', 3)
    .on('mouseover', function(event, d) {
      d3.select(this)
        .attr('opacity', 0.8)
      
      const tooltip = d3.select(tooltipRef.value)
      const totalIn = d.targetLinks.reduce((sum, l) => sum + l.value, 0)
      const totalOut = d.sourceLinks.reduce((sum, l) => sum + l.value, 0)
      
      tooltip
        .style('display', 'block')
        .style('left', (event.offsetX + 10) + 'px')
        .style('top', (event.offsetY - 10) + 'px')
        .html(`
          <div><strong>${d.name}</strong></div>
          <div>流入: ${totalIn} 次</div>
          <div>流出: ${totalOut} 次</div>
        `)
    })
    .on('mouseout', function() {
      d3.select(this)
        .attr('opacity', 1)
      
      d3.select(tooltipRef.value).style('display', 'none')
    })

  node.append('text')
    .attr('x', d => d.x0 < innerWidth / 2 ? d.x1 + 6 : d.x0 - 6)
    .attr('y', d => (d.y1 + d.y0) / 2)
    .attr('dy', '0.35em')
    .attr('text-anchor', d => d.x0 < innerWidth / 2 ? 'start' : 'end')
    .attr('fill', '#eee')
    .attr('font-size', '12px')
    .text(d => d.name)
}

onMounted(() => {
  nextTick(() => {
    drawSankey()
  })

  window.addEventListener('resize', () => {
    nextTick(() => {
      drawSankey()
    })
  })
})

watch(() => props.data, () => {
  nextTick(() => {
    drawSankey()
  })
}, { deep: true })
</script>

<style scoped>
.sankey-wrapper {
  width: 100%;
  height: 500px;
  position: relative;
}

.sankey-wrapper svg {
  width: 100%;
  height: 100%;
}

.tooltip {
  position: absolute;
  background: rgba(0, 0, 0, 0.9);
  color: #fff;
  padding: 10px 15px;
  border-radius: 6px;
  font-size: 0.85rem;
  pointer-events: none;
  z-index: 1000;
  border: 1px solid #444;
}

.node rect {
  transition: opacity 0.2s;
}

.link {
  transition: stroke-opacity 0.2s;
}
</style>
