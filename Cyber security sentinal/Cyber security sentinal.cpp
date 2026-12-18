
#include <iostream>
#include "AlertManager.h"
#include "Dashboard.h"
#include "LinkedList.h"
#include "ThreatEngine.h"

using namespace std;

int main()
{
    AlertManager alertManager;
    LinkedList packetList;
    ThreatEngine threatEngine;

    char filename[] = "network_traffic.csv";

    packetList.loadFromCSV(filename);

    int totalPackets = packetList.countPackets();

    cout << "Total Packets Loaded: " << totalPackets << endl;

    Packet packet;
    int alertsCreated = 0;

    for (int i = 0; i < totalPackets; i++)
    {
        if (packetList.getPacketAt(i, packet))
        {
            ThreatRecord threat = threatEngine.analyzePacket(packet);

            if (alertManager.addThreat(threat))
            {
                alertsCreated++;
            }
        }
    }

    cout << "Threat Analysis Completed." << endl;
    cout << "Total Alerts Created: " << alertsCreated << endl;

    cout << "Suspicious Alerts: "
        << alertManager.getSuspiciousCount() << endl;

    cout << "High Risk Alerts: "
        << alertManager.getHighRiskCount() << endl;

    Dashboard dashboard;

    dashboard.run(alertManager, packetList, totalPackets);

    return 0;
}
