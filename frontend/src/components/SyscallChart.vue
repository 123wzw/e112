<template>
  <div class="chart-wrapper" ref="chartContainer">
    <div v-if="loading" class="loading">
      <div class="spinner"></div>
    </div>
    <svg v-else ref="svgRef"></svg>
    <div class="tooltip" ref="tooltipRef" style="display: none;"></div>
    <div class="legend">
      <div v-for="(color, name) in colorScale" :key="name" class="legend-item">
        <span class="legend-color" :style="{ background: color }"></span>
        <span>{{ name }}</span>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted, watch, nextTick } from 'vue'
import * as d3 from 'd3'

const props = defineProps({
  data: {
    type: Array,
    default: () => []
  },
  loading: {
    type: Boolean,
    default: false
  }
})

const chartContainer = ref(null)
const svgRef = ref(null)
const tooltipRef = ref(null)

const colorScale = {
  'openat': '#667eea',
  'openat_ret': '#764ba2',
  'execve': '#f093fb',
  'execve_ret': '#f5576c',
  'default': '#4facfe'
}

function getColor(syscall) {
  return colorScale[syscall] || colorScale['default']
}

function drawChart() {
  if (!svgRef.value || !props.data || props.data.length === 0) return

  const container = chartContainer.value
  const width = container.clientWidth
  const height = 400
  const margin = { top: 20, right: 30, bottom: 60, left: 60 }

  const svg = d3.select(svgRef.value)
  svg.selectAll('*').remove()
  svg.attr('viewBox', `0 0 ${width} ${height}`)

  const innerWidth = width - margin.left - margin.right
  const innerHeight = height - margin.top - margin.bottom

  const g = svg.append('g')
    .attr('transform', `translate(${margin.left},${margin.top})`)

  const parsedData = props.data.map(d => ({
    ...d,
    time: new Date(d.time)
  }))

  const x = d3.scaleTime()
    .domain(d3.extent(parsedData, d => d.time))
    .range([0, innerWidth])
    .nice()

  const y = d3.scaleLinear()
    .domain([0, d3.max(parsedData, d => d.count) || 10])
    .range([innerHeight, 0])
    .nice()

  g.append('g')
    .attr('class', 'grid')
    .attr('transform', `translate(0,${innerHeight})`)
    .call(
      d3.axisBottom(x)
        .tickSize(-innerHeight)
        .tickFormat('')
    )

  g.append('g')
    .attr('class', 'grid')
    .call(
      d3.axisLeft(y)
        .tickSize(-innerWidth)
        .tickFormat('')
    )

  g.append('g')
    .attr('transform', `translate(0,${innerHeight})`)
    .style('color', '#aaa')
    .call(
      d3.axisBottom(x)
        .ticks(8)
        .tickFormat(d3.timeFormat('%H:%M:%S'))
    )
    .selectAll('text')
    .style('font-size', '11px')

  g.append('g')
    .style('color', '#aaa')
    .call(d3.axisLeft(y).ticks(5))
    .selectAll('text')
    .style('font-size', '11px')

  g.append('text')
    .attr('transform', 'rotate(-90)')
    .attr('y', -50)
    .attr('x', -innerHeight / 2)
    .attr('text-anchor', 'middle')
    .style('fill', '#aaa')
    .style('font-size', '12px')
    .text('调用次数')

  const syscalls = [...new Set(parsedData.map(d => d.syscall))]
  
  syscalls.forEach(syscall => {
    const syscallData = parsedData
      .filter(d => d.syscall === syscall)
      .sort((a, b) => a.time - b.time)

    if (syscallData.length < 2) return

    const line = d3.line()
      .x(d => x(d.time))
      .y(d => y(d.count))
      .curve(d3.curveMonotoneX)

    g.append('path')
      .datum(syscallData)
      .attr('fill', 'none')
      .attr('stroke', getColor(syscall))
      .attr('stroke-width', 2)
      .attr('d', line)

    g.append('path')
      .datum(syscallData)
      .attr('fill', getColor(syscall))
      .attr('fill-opacity', 0.1)
      .attr('stroke', 'none')
      .attr('d', line
        .y0(innerHeight)
        .y1(d => y(d.count))
      )
  })

  const tooltip = d3.select(tooltipRef.value)

  g.selectAll('.dot')
    .data(parsedData)
    .enter()
    .append('circle')
    .attr('cx', d => x(d.time))
    .attr('cy', d => y(d.count))
    .attr('r', 4)
    .attr('fill', d => getColor(d.syscall))
    .attr('opacity', 0)
    .on('mouseover', function(event, d) {
      d3.select(this)
        .transition()
        .duration(200)
        .attr('opacity', 1)
        .attr('r', 6)

      tooltip
        .style('display', 'block')
        .style('left', (event.offsetX + 10) + 'px')
        .style('top', (event.offsetY - 10) + 'px')
        .html(`
          <div class="time">${d3.timeFormat('%Y-%m-%d %H:%M:%S')(d.time)}</div>
          <div><strong>${d.syscall}</strong>: ${d.count} 次</div>
          ${d.process ? `<div>进程: ${d.process}</div>` : ''}
        `)
    })
    .on('mouseout', function() {
      d3.select(this)
        .transition()
        .duration(200)
        .attr('opacity', 0)
        .attr('r', 4)

      tooltip.style('display', 'none')
    })
}

onMounted(() => {
  nextTick(() => {
    drawChart()
  })

  window.addEventListener('resize', () => {
    nextTick(() => {
      drawChart()
    })
  })
})

watch(() => props.data, () => {
  nextTick(() => {
    drawChart()
  })
}, { deep: true })
</script>
